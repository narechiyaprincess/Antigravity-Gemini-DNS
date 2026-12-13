<p align="center">
  <img src="../../assets/brand/app-icon.png" width="96" alt="AGDNS icon">
</p>

<h1 align="center">AGDNS</h1>

<p align="center">
  A portable open-source Windows 10/11 x64 utility that benchmarks DNS/DoH profiles and applies selective name resolution <b>only</b> to Antigravity, Gemini, and chosen Google services.<br>
  All other traffic on your computer stays on standard Windows routing.
</p>

<p align="center">
  <b>Windows 10 (1809+) / 11 x64 · Portable EXE (.NET bundled) · Open Source (MIT)</b><br>
  <sub>Current published release: <a href="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3">v1.2.3</a>.</sub>
</p>

<p align="center">
  <a href="../../README.md">Русский</a> · <b>English</b>
</p>

<p align="center">
  <a href="#key-features">Features</a> ·
  <a href="#how-the-network-layer-works">How it works</a> ·
  <a href="#dnsdoh-profiles">Profiles</a> ·
  <a href="#built-in-patcher">Patcher</a> ·
  <a href="#diagnostics-and-conflicts">Diagnostics</a> ·
  <a href="#installation-and-getting-started">Usage</a> ·
  <a href="#building-from-source">Build</a> ·
  <a href="#documentation">Docs</a>
</p>

<p align="center">
  <img src="../../assets/screenshots/bridge-en.png" width="260" alt="Bridge tab: connected and verified DNS/TLS status with 5 independent service toggles">
  &nbsp;
  <img src="../../assets/screenshots/benchmark-en.png" width="260" alt="Test tab: built-in DNS/DoH profiles with expandable reserve pool">
  &nbsp;
  <img src="../../assets/screenshots/patcher-en.png" width="260" alt="Patch tab: Antigravity, Antigravity IDE, and CLI (agy) patcher with Dry-Run and restore">
</p>
<p align="center"><sub>Native AGDNS UI: Bridge with 5 independent service toggles, Test across DNS/DoH profiles, and the built-in Patch tab.</sub></p>

---

## Why AGDNS

When Antigravity, Gemini, or specific Google services are restricted regionally or via DNS filtering, routing the entire machine through a full VPN often disrupts local services and adds latency.

**AGDNS solves this selectively:**

- Creates **domain-scoped Windows NRPT** (Name Resolution Policy Table) rules exclusively for selected services and binds them to a verified DNS-over-HTTPS (DoH) provider.
- On **Windows 10** without native OS DoH cmdlets, uses Plain DNS via NRPT with an automatic fallback to a scoped `hosts` mode (`DoH + TLS`) if port 53 is unavailable.
- Includes an **independent built-in Patcher** for local client-side region checks in Antigravity, Antigravity IDE, and CLI (`agy`).
- Enforces strict ownership boundaries: modifies only its own rules, backs up state before consent-based conflict resolution, and restores cleanly on disconnect.

> **Scope boundary:** AGDNS is **not a VPN** and does not guarantee account sign-in or model availability. A green Bridge status confirms verified DNS and TLS routing, not authenticated service access or server-side account eligibility (`HTTP 403/500`).

---

## Supported Services and Scopes

All five toggles on the **Bridge** tab are independent (at least one must be selected). Exact domain lists come from [`src/app/profiles.json`](../../src/app/profiles.json):

| UI Toggle | CLI Flag | Target Domains / NRPT Namespaces | Purpose |
| --- | --- | --- | --- |
| **Antigravity** | `--antigravity` | `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com` | Core Antigravity client and API |
| **Antigravity IDE** | `--ide` | Shares `EffectiveCore` exact hosts | Antigravity IDE desktop app |
| **CLI (`agy`)** | `--cli` | Shares `EffectiveCore` exact hosts | `agy` command-line client |
| **Gemini Desktop** | `--gemini` / `--gemini-desktop` | `gemini.google.com`, `geminiweb-pa.clients6.google.com` | Gemini desktop and web client |
| **Browser** | `--browser` | `.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google` | Suffix rules for Google services in browsers |

`Antigravity`, `Antigravity IDE`, and `CLI (agy)` share the core exact host set (`EffectiveCore`), avoiding redundant UAC reconnects when toggling among them and preserving `1.1.0` journal compatibility (`JC-1`).

---

## Key Features

- <img src="../../assets/icons/globe.svg" width="16" height="16" alt=""> **Scoped DNS/DoH Bridge (Windows 10 1809+ and Windows 11).** Uses Windows NRPT + native DoH (`AllowFallbackToUdp=false`) on Windows 11. On Windows 10 without native DoH, uses Plain DNS via NRPT and cascades to scoped `hosts` (`DoH + TLS`) with hosts-aware verification and preservation of user `hosts` lines on restore.
- <img src="../../assets/icons/gauge.svg" width="16" height="16" alt=""> **17-Profile Audited Catalog, Custom DoH Profiles, and Benchmarking.** Built-in catalog `2026.12.08.1` includes **7 primary** and **10 reserve** profiles. Add your own HTTPS DoH profiles in **Settings** or CLI (`custom-profiles.json`) with L1–L4 checks, import, and export. Benchmarking tests DoH, TLS, and HTTP responses (10 s budget, `MaxParallel = 4`), demotes profiles hitting Google `/sorry` or `HTTP 429`, and supports 3-tier failover (**Top-3 → Primary → Reserve**).
- <img src="../../assets/icons/check.svg" width="16" height="16" alt=""> **Active Conflict Resolution and Partial Bridge.** Detects foreign NRPT rules (including AG Unlocker remnants), `hosts` overlaps, DoH conflicts, dead local proxies, Windows Firewall `DefaultOutboundAction=Block`, Zapret / Zapret 2 (with WAL transactions and elevated UAC handling for protected directories), and strict VPN kill switches. **Resolve…** saves backups and rolls them back on disconnect; partial domain overlap supports `PARTIAL_BRIDGE_ACTIVE`.
- <img src="../../assets/icons/power.svg" width="16" height="16" alt=""> **Built-in Client Patcher (Patch tab).** Local scanning, **Dry-Run** preview, application, and rollback for **Antigravity** (`2.40+`), **Antigravity IDE**, and **CLI (`agy`)** (`1.5.25+` / `1.5.30+` with paired `~/.gemini/bin/agy.exe` + `%LOCALAPPDATA%\agy\bin\agy.exe` sync), resilient fail-closed signatures, streaming SHA-256 hashing, and an isolated backup vault.
- <img src="../../assets/icons/info.svg" width="16" height="16" alt=""> **L1–L5 Layered Diagnostics and 10-Layer Doctor.** Separates DoH/DNS (L1), Windows policy (L2), TLS SNI (L3), and HTTP responses (L4) with Google `/sorry` anti-bot, `HTTP 429`, and `IP A ≠ IP B` mismatch detection. The **Logs** overlay redacts secrets and builds a non-blocking, editable support report.
- <img src="../../assets/icons/gear.svg" width="16" height="16" alt=""> **UI, Tray, and Automation.** Full RU/EN UI (96–200% DPI), toggleable **Interface animations** (`0%` CPU when idle or in the tray, and `43%` lower CPU usage in the active window), offline changelog and built-in update check on the **Info** tab, status-colored tray icon, standard and elevated autostart, config export/import (`--config-export` / `--config-import`), and CLI.

---

## How the Network Layer Works

```mermaid
flowchart TD
    UI["AGDNS UI / CLI\nprepare · benchmark · route context"] --> TRUST["Preview & Explicit Provider Consent"]
    TRUST --> UAC["UAC → Engine.ps1\noperation.lock · re-verify context"]
    UAC --> JRN["CAS Journal state.json\nJC-1 · Generation · Owner"]
    UAC --> WIN11["Windows 11\nNRPT + native DoH"]
    UAC --> WIN10["Windows 10 (1809+)\nNRPT Plain DNS"]
    WIN10 -. "port 53 blocked" .-> ALT["Scoped hosts fallback\nDoH + TLS · exact hosts"]
    WIN11 --> VER["Flush DNS Cache & Verify\nWindows Resolver + TLS"]
    WIN10 --> VER
    ALT --> VER
```

1. **Unprivileged preparation.** Without elevation, AGDNS captures a state snapshot (journal, NRPT rules, effective policy, DoH registrations), probes the provider through a read-only network worker, and records the active route context.
2. **Trust model.** The selected DNS/DoH provider receives DNS queries only for selected service domains and may return addresses of its SNI proxy. DoH encrypts DNS queries rather than all PC traffic; TLS certificate chain and revocation checks always remain enabled. Catalog consent is granted once and can be revoked by resetting settings.
3. **Atomic elevated apply.** Elevated `Engine.ps1` acquires exclusive `operation.lock`, re-verifies the provider, context revision, and route, writes intent to `state.json`, creates owned NRPT (`AgDns:<owner>`) and DoH entries, flushes the Windows DNS cache, and confirms live Windows resolver answers.
4. **Route monitoring and verified status.** AGDNS watches Wi-Fi/Ethernet and VPN route changes, re-verifies an active bridge on startup and network transitions, and shows green status (**Bridge connected** / **DNS, TLS and route verified**) only after confirmed DNS, TLS, and route checks. `--assisted-connect` checks direct access first.

---

## DNS/DoH Profiles

### Built-in Catalog (`2026.12.08.1`)

Following a live security audit, the catalog includes **17 active profiles**:

- **Primary pool (7 profiles):**
  - 5 standard (Tier A): `dns.malw.link` (default), `dns.bezmezhau.com`, `free.pereval.top`, `sync.bezmezhau.com`, `pereval.portbuddy.tech`;
  - 2 experimental (Tier B, explicit user choice without auto-failover): `luma.dagami.ru`, `dns.magicdns.ru`.
- **Reserve pool (10 experimental Tier B profiles, expandable):** `dns.zapret.moe`, `dns.dagami.ru`, `ad.dagami.ru`, `api.magicinfo.art`, `dns.magicdns.ru-8443`, `api.magicinfo.art-8443`, `api.magicinfo.art-rpc`, `5u35p8m9i7.cloudflare-gateway.com`, `doh.dagami.ru-2053`, `doh.dagami.ru`.
- **Retired entries (`retired`, 13 entries):** `xbox-dns.ru`, `dns.comss.one`, `dns.dns-ai.ru`, `cf.dns-ai.ru`, `dns.wlrus.cfd`, `d.webshiftvpn.ru`, and `geohide.ru` / `astracat` / `dns.commonnet.work` nodes. IDs are never reused; an already active retired bridge remains visible and disconnectable.

### Custom DNS/DoH Profiles

When public SmartDNS nodes degrade or trigger Google `/sorry` anti-bot challenges, you can use your own HTTPS DoH server:

- **In the UI:** **Settings → Custom DNS profiles** — add, edit, verify (L1–L4), import, export, and reset; custom profiles appear directly on the **Bridge** and **Test** tabs.
- **Via CLI:** `--custom-profile-list`, `--custom-profile-add`, `--custom-profile-remove`, `--custom-profile-test`, `--custom-profile-export`, `--custom-profile-import`, `--custom-profile-reset`.
- **Storage and rules:** stored locally in `%LOCALAPPDATA%\AntigravityDnsUnlocker\custom-profiles.json` (up to 32 profiles, 256 KiB limit, `https://` domain URLs only, 0–4 public IPv4 pins; legacy custom settings migrate automatically).

---

## Built-in Patcher

While the DNS bridge opens the network path, Antigravity clients also enforce a local client-side region check. The **Patch** tab (and `--patcher-*` CLI) handles this independently of the DNS bridge:

- **Three independent targets:**
  - **Antigravity** (`resources\bin\language_server.exe`, rules `antigravity-ls-region-x64` and `antigravity-ls-region-240-x64` for `2.40+`);
  - **Antigravity IDE** (`resources\app\out\main.js`, rule `antigravity-ide-region-js`, version detection via `product.json` `ideVersion` and Electron JS cache cleanup);
  - **CLI (`agy`)** (`agy.exe`, rules `agy-cli-eligibility-x64`, `agy-cli-eligibility-1525-x64`, and `agy-cli-eligibility-1530-x64` for `1.5.30+`, automatic sync of paired copies `~/.gemini/bin/agy.exe` and `%LOCALAPPDATA%\agy\bin\agy.exe` used by **Antigravity IDE**, plus locking-process diagnostics on `TARGET_IN_USE`).
- **Isolation and safety:** never touches NRPT, DoH, or `hosts`. Stores data in `%ProgramData%\AntigravityDnsUnlocker\patcher\` (`patcher-journal.json` with CAS, `patcher.lock`, SHA-256 original backups). Supports **Dry-Run** preview of hunks and checksums before writing, rejects symlinks/reparse points, forbids auth-bypass rules, uses streaming SHA-256 (avoiding loading the full 268+ MiB `agy.exe` into memory), and fails closed on unknown builds (`NoVerifiedRuleForBuild`).
- **Caveats:**
  - Patching signed third-party binaries (`agy.exe`, `language_server.exe`) removes their Authenticode signature (displayed neutrally as *“removed by AGDNS patch (Google LLC)”*); restoring the original backup restores the signature completely.
  - When a client updates, status changes to `StaleAfterUpdate` until re-verified.
  - The patcher addresses only the local client-side region check and **never** bypasses server `HTTP 403/500` errors, account restrictions, or plan limits.

---

## Diagnostics and Conflicts

<p align="center">
  <img src="../../assets/screenshots/diagnostics-en.png" width="260" alt="10-layer Doctor diagnostics showing foreign NRPT, port 53, browser Secure DNS, network, and journal">
  &nbsp;
  <img src="../../assets/screenshots/settings-en.png" width="260" alt="Settings tab: startup, tray, language, Google browser, reserve offer, update check, reset">
  &nbsp;
  <img src="../../assets/screenshots/info-en.png" width="260" alt="Info tab: version info, GitHub update check, GitHub and Telegram links">
</p>
<p align="center"><sub>10-layer Doctor diagnostics, Settings, and Info tab.</sub></p>

- **L1–L5 Layered Diagnostics and 10-Layer Doctor:**
  - Network checks separate DoH/DNS (**L1**), Windows policy (**L2**), TLS SNI (**L3**), and HTTP responses (**L4**, detecting Google `/sorry` anti-bot redirects and `HTTP 429`); application/account access (**L5**) is verified inside the target service.
  - **Doctor** (Test → Logs → Diagnostics, or `F6`) checks network, journal, NRPT/`hosts` rules, conflicts (foreign NRPT, GPO, `hosts`, `Dnscache` service, Firewall, Zapret, AmneziaVPN kill switch, dead proxy, `proxy-ide-override`, `ag-unlocker-loopback`), port 53, provider DoH/TLS, live Windows resolver answers (including `IP A ≠ IP B` mismatch), target TLS, VPN/proxy, and browser Secure DNS.
- **Active Conflict Resolution (Resolve…):** previews planned actions before elevation and saves backups (`conflict-backup.json` and `conflict-user-backup.json`) that automatically roll back on disconnect (unless permanent cleanup is chosen). If third-party software or an admin modifies a backed-up DoH/NRPT record afterward, rollback refuses to overwrite it and keeps the backup.
- **Logs and Support Reports:** the **Logs** overlay shows concise screen messages while preserving full technical details for copying, and automatically redacts tokens, API keys, passwords, Windows usernames, and custom profile names. Support reports run in the background without blocking the UI, open in an editable preview, and are never sent automatically.

---

## VPN and Network Compatibility

| Software / Configuration | Interaction | AGDNS Behavior |
| --- | --- | --- |
| **VPN / TUN** (AmneziaVPN, Mihomo, sing-tun, WARP, etc.) | May capture traffic or DNS outside NRPT; strict kill switches block external DoH | Detects `Tunnel` adapters and AmneziaVPN kill switch in Doctor; offers scoped `hosts` fallback (`DoH + TLS`) without disabling the kill switch |
| **Zapret / Zapret 2** (`winws.exe` / `winws2.exe` / `WinDivert`) | May interfere with provider DoH/HTTPS connections | Detects missing exclusions and optionally adds provider entries to `exclude-user` via WAL transactions with backup, manual-edit preservation, and elevated UAC support for protected directories |
| **Browser Secure DNS** (Chrome, Edge, Brave, Firefox, etc.) | Bypasses the Windows resolver | Flags a warning in Doctor and on Bridge, and opens the selected browser's settings page; never edits browser files |
| **Windows Firewall** | `DefaultOutboundAction=Block` blocks DoH (443) / Plain DNS (53); explicit outbound Block rules are hard policy | Optionally adds scoped Allow rules for `DefaultOutboundAction=Block`; never disables explicit third-party Block rules (`HardPolicy`) (UDP/443 QUIC rules are not flagged in DoH mode) |
| **Group Policy (GPO) NRPT** | Overrides local NRPT rules | Reports `NRPT_GPO_CONFLICT` before writing and offers scoped `hosts` fallback |
| **Local proxies / third-party unlockers** (`ag_dns.exe`, `ag_unlocker.exe`, `AG_UNLOCKER_NRPT_V2`) | Intercept target domains or route to unreachable `127.0.0.1` | Detects and cleans up only on consent with full backup and rollback |

---

## Security, Recovery, and Rollback

Core invariants are defined in [`src/OWNERSHIP.md`](../../src/OWNERSHIP.md) (`INV-01`–`INV-12`):

- **Single writer and proven ownership:** only elevated `Engine.ps1` writes DNS policy under `operation.lock` restricted to `SYSTEM` and `Administrators`. Restore removes only rules confirmed by `AgDns:<owner>`, journal entry, and canonical field fingerprint; foreign, shared, and user `hosts` entries are preserved.
- **CAS journal and fail-closed recovery:** `state.json` writes atomically with SHA-256 CAS and monotonic `Generation`; corrupted journals or `conflict-backup.json` fail closed. Interrupted elevations lock further mutations until recovery (**Restore**).
- **Runtime integrity:** embedded scripts stage to a protected ACL directory verified against reparse points and SHA-256 before every PowerShell launch; `CheckRunningImage` compares the on-disk EXE against the running image.
- **Emergency recovery:** `--restore`, `--recovery-instructions -`, and embedded `EmergencyRestore.ps1` (`--export-scripts`) provide CLI/manual rollback under the same ownership rules.

---

## System Requirements

- **OS:** Windows 11 x64 (primary: NRPT + native DoH) or Windows 10 x64 build **17763 (1809)** or later (NRPT Plain DNS / `hosts` fallback; 2004–22H2 recommended).
- **Windows components:** Windows PowerShell 5.1, working CIM/WMI, running `Dnscache` service.
- **Runtime:** .NET 10 Windows Desktop runtime is bundled inside the portable EXE — no separate .NET install required.
- **Privileges:** standard user for status, benchmarks, and diagnostics; **UAC** for bridge connect/disconnect, system conflict resolution, protected patcher writes, and elevated autostart setup.

---

## Installation and Getting Started

Release [`v1.2.3`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3) is available as the portable `AGDNS-1.2.3-win-x64.exe` (and `AGDNS-1.2.3-win-x64.zip`).

### Quick Start

1. Download the EXE from the release page and compare its SHA-256 with `0A95D903736931639A695D7F1F830D97C3557770B9DA8C9CA37E0EDFDD569504`:
   ```powershell
   Get-FileHash .\AGDNS-1.2.3-win-x64.exe -Algorithm SHA256
   ```
2. Place the downloaded EXE in a permanent user-writable folder such as `D:\Tools\AGDNS\`.
3. On the **Test** tab, run a benchmark (7 primary profiles; expand **Reserve pool (10)** or add your own profile in **Settings → Custom DNS profiles** if needed).
4. On the **Bridge** tab, select a provider and target services (`Antigravity`, `Antigravity IDE`, `CLI (agy)`, `Gemini Desktop`, `Browser`), click **Connect bridge**, and approve provider consent and UAC.
5. Wait for **Bridge connected** and test your service. If Antigravity clients need a local region patch, open **Patch**, run **Dry-Run**, and apply if the build signature matches.

### Upgrading from Previous Versions

- **Upgrading from `1.2.0` / `1.2.1` / `1.2.2` to `1.2.3`:** download and verify `AGDNS-1.2.3-win-x64.exe` (or update in-place from **Info** when `AGDNS-1.2.3-win-x64.zip` and `SHA256SUMS.txt` are attached to the release). When replacing manually, disconnect any active bridge in the old version, wait for restore, exit from the tray, and replace the EXE. Settings, the machine journal, and the patcher vault are stored separately from the EXE.
- **From `1.1.0`:** automatic self-update is not supported — disconnect the active bridge in `1.1.0`, wait for restore confirmation, exit via the tray, and replace the EXE manually.

### Disconnecting and Removing Cleanly

- Always use **Disconnect** (or **Restore**) and approve UAC to remove Windows DNS rules and roll back temporary conflict fixes.
- Closing the window, exiting the tray, or deleting the EXE **does not** remove active NRPT/DoH/`hosts` rules.
- To remove the app completely: disconnect the bridge → restore patched files on **Patch** if needed → disable autostart in **Settings** → exit via the tray → delete the EXE.
- **Never delete** `%ProgramData%\AntigravityDnsUnlocker\state.json` manually while a bridge is active.

---

## Known Limitations

- **Unsigned EXE (`NotSigned`):** `AGDNS.exe` is not signed with a paid Authenticode certificate, so Windows SmartScreen may warn on first launch. Verify `SHA256SUMS.txt` or build reproducibly from source (see [`docs/RELEASE_SIGNING_GUIDE.md`](../RELEASE_SIGNING_GUIDE.md)).
- **Public SmartDNS providers:** free DoH availability and Google `/sorry` anti-bot challenges depend on the network and operator. Use **Settings → Custom DNS profiles** if public nodes degrade.
- **Platform scope (Windows 10 / ARM64):** targets Windows 11 x64 and Windows 10 x64 (`1809+`); ARM64 is unsupported. Windows 10 Plain DNS and `ALT_HOSTS_ACTIVE` paths are verified by offline automated tests, while native field testing on a separate Windows 10 VM was not run in the `1.2.2` cycle; without native DoH, Plain DNS confidentiality depends on the local network.
- **Patcher:** tied to verified client build signatures (`NoVerifiedRuleForBuild` on mismatch) and removes Authenticode signatures on modified binaries until rollback.
- **Protected directories:** in-place self-update intentionally refuses read-only paths (`C:\Program Files\...`, `TARGET_NOT_WRITABLE`); replace the EXE manually.
- **Offline gate and excluded components:** the 29-step automated `STANDARD` offline gate does not replace live UAC acceptance on a target machine; the test stand and experimental broker are excluded from Release EXE (`exit 3`).

---

## Building from Source

Requires **Windows 10/11 x64**, **Windows PowerShell 5.1**, and **.NET SDK 10.0.402** (or newer patch in the `10.0.4xx` band per [`global.json`](../../global.json)). No third-party NuGet packages are used.

```powershell
# Build Release portable EXE (win-x64, self-contained, single-file)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\app\Build.ps1

# Verify version and embedded script integrity
.\src\.work\build\AGDNS.exe --version | Out-Host
.\src\.work\build\AGDNS.exe --verify-scripts | Out-Host
```

Output is written to `src\.work\build\AGDNS.exe`. Release builds for `1.2.3` are deterministic (`Deterministic=true`, `PathMap`) and use `PublishTrimmed=true`, `TrimMode=full` (application assembly rooted), `SatelliteResourceLanguages=en;ru`, single-file compression, and selective ReadyToRun (`PublishReadyToRun=true`, `PublishReadyToRunComposite=false` for hot startup assemblies).

```powershell
# Offline verification suites (non-admin safe)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode FAST
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD

# Read-only CLI diagnostics
.\src\.work\build\AGDNS.exe --profiles-list | Out-Host
.\src\.work\build\AGDNS.exe --custom-profile-list | Out-Host
.\src\.work\build\AGDNS.exe --doctor | Out-Host
.\src\.work\build\AGDNS.exe --benchmark --no-history | Out-Host
.\src\.work\build\AGDNS.exe --patcher-scan | Out-Host
```

See [`docs/BUILD.md`](../BUILD.md) and [`docs/TESTING.md`](../TESTING.md) for packaging, reproducibility, and test gates.

---

## Version History

| Version | Date | Highlights |
| --- | --- | --- |
| **1.0.0** | 2026-10-15 | Initial public release: scoped NRPT/DoH bridge, provider benchmarks, tray, autostart, RU/EN, basic restore ([v1.0.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.0.0)). |
| **1.1.0** | 2026-10-26 | Renamed to AGDNS, independent service scopes, direct-first, Doctor, Schema 2 journal, elevated autostart, 10 s benchmark budget, config export/import ([v1.1.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.1.0)). |
| **1.2.0** | 2026-12-02 | Built-in Patcher (Antigravity / IDE / CLI), expanded catalog & 3-tier failover, active conflict resolution & scoped `hosts` fallback, partial bridge, Windows 10 (1809+) support, verified GitHub updater, hardened ACL/CAS, 5-tab UI ([v1.2.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.0)). |
| **1.2.1** | 2026-12-04 | Hotfix release: unified `BridgeVerified` state & tray sync, Antigravity IDE 2.9+ (`ideVersion`) & 4-site `CLI (agy --hub)` patcher with dual-copy sync, NRPT/`hosts`/Firewall rollback fixes, `BootId` latches, Zapret 2 support, and trimmed + selective ReadyToRun build ([v1.2.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.1)). |
| **1.2.2** | 2026-12-09 | Consolidated stabilization release: audited 17-profile catalog (7 primary + 10 reserve), custom DNS/DoH profiles in Settings & CLI, L1–L5 diagnostics with `/sorry` and `HTTP 429` detection, `CLI (agy)` `1.5.25+` patcher & streaming SHA-256, Zapret WAL + elevated support, redesigned Info tab with offline changelog, `0%` idle CPU & `43%` lower active CPU ([v1.2.2](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.2), [release notes](../v1.2.2/RELEASE_NOTES_1.2.2.md)). |
| **1.2.3** | 2026-12-13 | Hotfix release: Antigravity `2.40+` & CLI (`agy`) `1.5.30+` resilient fail-closed patcher signatures, instant post-mutation UI refresh & progressive 230–300 MB scanning, admin-mode `Google LLC` CLI support, cross-PC discovery & file/folder Browse, fixed GitHub update check (`Antigravity-Gemini-DNS` + `AGDNS` alias), `CompactDialog` DPI overlap fix, and Patch tab UI/UX polish ([v1.2.3](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3), [changelog](../../CHANGELOG.md)). |

---

## Documentation

| Users | Developers & Auditors |
| --- | --- |
| [Русский README](../../README.md) | [Documentation Index (RU)](../INDEX.md) |
| [Changelog (RU)](../../CHANGELOG.md) | [Architecture & File Map (RU)](../ARCHITECTURE.md) |
| [Release Verification & Signing (RU)](../RELEASE_SIGNING_GUIDE.md) | [Ownership Invariants & Bridge States](../../src/OWNERSHIP.md) |
| [Security Policy (RU)](../../SECURITY.md) | [CLI, Paths & Environment (RU)](../INTERFACES.md) |
| [Compatibility Identifiers](../COMPATIBILITY-IDENTIFIERS.md) | [Build (RU)](../BUILD.md) · [Testing (RU)](../TESTING.md) |
| [Attribution & Licenses](../ATTRIBUTION.md) | [Network Field Test (RU)](../NETWORK_COMPATIBILITY_FIELD_TEST.md) · [Test Stand (RU)](../TEST_STAND.md) |
| [v1.2.2 Release Notes](../v1.2.2/RELEASE_NOTES_1.2.2.md) | [Module Contracts: Assisted](../../src/ASSISTED.md) · [Catalog](../../src/CATALOG.md) · [Probes](../../src/SCENARIO-PROBES.md) |

---

## License and Links

- **License:** [MIT License](../../LICENSE). Provided as-is without warranty; the project does not control third-party DNS providers or external service availability.
- **Repository & Issues:** [GitHub](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS) · [Report a bug](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/issues/new/choose) · [Security](../../SECURITY.md)
- **Project updates:** [Telegram — Sexelysium](https://t.me/sexelysium)
