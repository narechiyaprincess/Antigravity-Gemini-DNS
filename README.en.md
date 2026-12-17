<p align="center">
  <img src="assets/brand/readme-hero-1.2.4-en.png" alt="AGDNS 1.2.4 — Selective DNS/DoH Bridge, Reversible Browser Inject, and Built-in Patcher for Windows 10/11 x64" width="100%">
</p>

<p align="center">
  <a href="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.2"><img src="https://img.shields.io/badge/release-v1.2.4.2-4D8EFF?style=for-the-badge&labelColor=0D1322" alt="Release v1.2.4.2"></a>
  <img src="https://img.shields.io/badge/Windows-10%20(1809%2B)%20%2F%2011%20x64-1E293B?style=for-the-badge&logo=windows&logoColor=60A5FA&labelColor=0D1322" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/.NET%2010-Portable%20EXE-34D399?style=for-the-badge&labelColor=0D1322" alt="Portable EXE">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-F58A42?style=for-the-badge&labelColor=0D1322" alt="MIT License"></a>
  <a href="https://t.me/sexelysium"><img src="https://img.shields.io/badge/Telegram-@sexelysium-26A5E4?style=for-the-badge&logo=telegram&logoColor=white&labelColor=0D1322" alt="Telegram Sexelysium"></a>
</p>

<p align="center">
  <b>AGDNS</b> is a portable open-source Windows x64 utility that benchmarks DNS/DoH profiles, applies selective name resolution <b>only</b> to Antigravity, Gemini, and chosen Google services, configures 16 browsers automatically with zero MITM/Root CA, and patches local client region checks.<br>
  All other traffic on your PC stays on standard Windows routing.
</p>

<p align="center">
  <a href="README.md">Русский</a> · <b>English</b>
</p>

<p align="center">
  <a href="#whats-new-in-124">New in 1.2.4</a> ·
  <a href="#supported-services-and-scopes">Services</a> ·
  <a href="#reversible-browser-inject-16-browsers">Browser Inject</a> ·
  <a href="#dnsdoh-profiles">Profiles</a> ·
  <a href="#built-in-patcher">Patcher</a> ·
  <a href="#diagnostics-and-conflicts">Diagnostics</a> ·
  <a href="#installation-and-getting-started">Usage</a> ·
  <a href="#building-from-source">Build</a>
</p>

<p align="center">
  <img src="assets/brand/readme-showcase-1.2.4-en.png" alt="AGDNS 1.2.4 native UI: Bridge, Browser Inject overlay, and built-in Patcher" width="100%">
</p>
<p align="center"><sub>Native AGDNS 1.2.4 UI with embedded <b>AGDNS Sans</b> typography: Bridge with 5 independent service toggles, reversible Browser Inject, and the built-in Patch tab.</sub></p>

---

## What's New in 1.2.4

> [!TIP]
> **AGDNS 1.2.4** makes **Gemini, AI Studio, Antigravity Web, NotebookLM, DeepMind, and Google services work reliably inside your browser** in one click — without disabling global browser security, without MITM, and without installing a Root CA.

| Highlight | What shipped in 1.2.4 |
| --- | --- |
| **Reversible Browser Inject** | Inspects **16 Windows browsers** (including multi-install Firefox via `CityHash64` and built-in browser VPNs) + 1-click auto-configuration with fail-closed foreign GPO protection and automatic rollback on bridge disconnect. |
| **14 Google / AI Suffix Zones** | Browser scope expanded from 5 to **14 zones** (`.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net`). |
| **Honest Browser Tile & `AGDNS Sans`** | Green ✓ on the Browser tile appears only when NRPT/hosts is verified and browser Secure DNS bypass is resolved; ships embedded **`AGDNS Sans`** typography (SIL OFL 1.1) verified across 96–192 DPI (RU/EN). |

---

## Why AGDNS

When Antigravity, Gemini, or specific Google services are restricted regionally or via DNS filtering, routing the entire machine through a full VPN often disrupts local services and adds latency.

**AGDNS solves this selectively:**

- Creates **domain-scoped Windows NRPT** (Name Resolution Policy Table) rules exclusively for selected services and binds them to a verified DNS-over-HTTPS (DoH) provider.
- On **Windows 10** without native OS DoH cmdlets, uses Plain DNS via NRPT with an automatic fallback to a scoped `hosts` mode (`DoH + TLS`) if port 53 is unavailable.
- Eliminates browser Secure DNS bypass via **reversible Browser Policy Inject** (zero MITM, zero Root CA, never intercepts 100% of traffic).
- Includes an **independent built-in Patcher** for local client-side region checks in Antigravity, Antigravity IDE, and CLI (`agy`).
- Enforces strict ownership boundaries (`INV-01`–`INV-12`): modifies only its own rules, backs up state before consent-based conflict resolution, and restores cleanly on disconnect.

> [!NOTE]
> **Scope boundary:** AGDNS is **not a VPN** and does not guarantee account sign-in or model availability. A green Bridge status confirms verified DNS, TLS, and browser routing, not authenticated service access or server-side account eligibility (`HTTP 403/500`).

---

## Supported Services and Scopes

All five toggles on the **Bridge** tab are independent (at least one must be selected). Exact domain lists come from [`src/app/profiles.json`](src/app/profiles.json):

| UI Toggle | CLI Flag | Target Domains / NRPT Namespaces | Purpose |
| --- | --- | --- | --- |
| **Antigravity** | `--antigravity` | `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com` | Core Antigravity client and API |
| **Antigravity IDE** | `--ide` | Shares `EffectiveCore` exact hosts | Antigravity IDE desktop app |
| **CLI (`agy`)** | `--cli` | Shares `EffectiveCore` exact hosts | `agy` command-line client |
| **Gemini Desktop** | `--gemini` / `--gemini-desktop` | `gemini.google.com`, `geminiweb-pa.clients6.google.com` | Gemini desktop and web client |
| **Browser** | `--browser` | **14 zones:** `.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net` | Google / Gemini / AI Studio / Antigravity / DeepMind / NotebookLM / Jules / Labs in browsers + reversible Browser Inject |

`Antigravity`, `Antigravity IDE`, and `CLI (agy)` share the core exact host set (`EffectiveCore`), avoiding redundant UAC reconnects when toggling among them and preserving `1.1.0` journal compatibility (`JC-1`).

---

## Reversible Browser Inject (16 Browsers)

Built-in **Secure DNS (DoH / TRR)** in modern browsers bypasses the Windows resolver (NRPT and `hosts`). In `1.2.4`, AGDNS not only detects this across 16 Windows browsers, it offers safe, reversible one-click auto-configuration right inside the **Browser** overlay (and via `--browser-detect`, `--browser-inject`, `--browser-inject-rollback`):

| Browser Family | Supported Browsers | Injection Mechanism | Restart | Rollback |
| --- | --- | --- | --- | --- |
| **Chromium (Policies)** | Chrome, Edge, Brave, Yandex, Vivaldi, Chromium, Thorium, Arc | Dynamic `HKLM\SOFTWARE\Policies\...` keys (`DnsOverHttpsMode = "off"`, `BuiltInDnsClientEnabled = 0`, optional QUIC/ECH compat) | Instant (dynamic policy reload) | Deletes only AGDNS-created values and empty parent keys (organization banner disappears) |
| **Firefox / Gecko** | Firefox (Stable, Dev, Nightly, ESR — exact `CityHash64` profile resolution), Waterfox, Zen, LibreWolf, Floorp | **Smart Split Mode:** adds only the 14 Google/AI zones to `network.trr.excluded-domains`, keeping user DoH intact for all other websites | Browser restart required | Restores user's original exclusions or deletes policy tree completely |
| **Opera** | Opera, Opera GX, Opera Air | Atomic `Local State` patch (`dns_over_https.mode = "off"`) **only when that specific install's process is closed**, with SHA-256 backup and drift detection | Launch after patch | Drift-safe SHA-256 backup restore |
| **Built-in VPNs** | Edge Secure Network, Opera VPN, Brave VPN, Yandex Protect / DNSCrypt | Detected cleanly in Doctor and Browser overlay (`BROWSER_BUILTIN_VPN_ACTIVE`) with clear guidance | — | Never silently toggled |

> **Hard invariants (`BO-01`–`BO-06`):** zero MITM, zero Root CA, zero WinDivert. If a foreign enterprise GPO already exists, AGDNS fails closed (`BROWSER_POLICY_FOREIGN_CONFLICT`) and never clobbers it. Disconnecting the bridge (`--restore` / **Disconnect**) rolls back all AGDNS browser policies automatically.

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
    WIN11 --> VER["Flush DNS Cache & Verify\nWindows Resolver + TLS + Browser Inject"]
    WIN10 --> VER
    ALT --> VER
```

1. **Unprivileged preparation.** Without elevation, AGDNS captures a state snapshot (journal, NRPT rules, effective policy, DoH registrations), probes the provider through a read-only network worker, and records the active route context.
2. **Trust model.** The selected DNS/DoH provider receives DNS queries only for selected service domains and may return addresses of its SNI proxy. TLS certificate chain and revocation checks always remain enabled.
3. **Atomic elevated apply.** Elevated `Engine.ps1` acquires exclusive `operation.lock`, re-verifies the provider and route, writes intent to `state.json`, creates owned NRPT (`AgDns:<owner>`) and DoH entries, flushes the Windows DNS cache, and confirms live Windows resolver answers.
4. **Route monitoring and verified status.** AGDNS watches Wi-Fi/Ethernet and VPN route changes, re-verifies an active bridge on startup and network transitions, and shows green status (**Bridge connected**) only after confirmed DNS, TLS, and route checks.

---

## DNS/DoH Profiles

<p align="center">
  <img src="assets/screenshots/benchmark-en.png" width="265" alt="Test tab: 7 primary and 10 reserve DoH profiles in AGDNS Sans">
  &nbsp;&nbsp;
  <img src="assets/screenshots/settings-en.png" width="265" alt="Settings tab: startup, tray, animations, browser selection, custom DNS profiles">
  &nbsp;&nbsp;
  <img src="assets/screenshots/info-en.png" width="265" alt="Info tab: version 1.2.4, offline changelog, GitHub update check">
</p>
<p align="center"><sub>Test tab across 17 audited DoH profiles, Settings with custom profiles & animations, and Info tab with built-in offline changelog.</sub></p>

### Built-in Catalog (`2026.12.16.1`)

- **Primary pool (7 profiles):**
  - **5 standard (Tier A):** `dns.malw.link` *(default)*, `dns.bezmezhau.com`, `free.pereval.top`, `sync.bezmezhau.com`, `pereval.portbuddy.tech`;
  - **2 experimental (Tier B):** `luma.dagami.ru`, `dns.magicdns.ru`.
- **Reserve pool (10 Tier B profiles, expandable):** `dns.zapret.moe`, `dns.dagami.ru`, `ad.dagami.ru`, `api.magicinfo.art`, `dns.magicdns.ru-8443`, `api.magicinfo.art-8443`, `api.magicinfo.art-rpc`, `5u35p8m9i7.cloudflare-gateway.com`, `doh.dagami.ru-2053`, `doh.dagami.ru`.
- **Smart benchmarking & failover:** 10 s network budget (`MaxParallel = 4`), separates DoH / TLS / HTTP responses, demotes nodes hitting Google `/sorry` or `HTTP 429`, and supports 3-tier failover (**Top-3 → Primary → Reserve**).

<details>
<summary>Retired entries (13) and Custom DNS/DoH Profiles</summary>

- **Retired (`13` entries):** `xbox-dns.ru`, `dns.comss.one`, `dns.dns-ai.ru`, `cf.dns-ai.ru`, `dns.wlrus.cfd`, `d.webshiftvpn.ru`, and `geohide.ru` / `astracat` / `dns.commonnet.work` nodes. IDs are never reused; an already active retired bridge stays visible and disconnectable.
- **Custom DNS/DoH Profiles:** manage in **Settings → Custom DNS profiles** or via CLI (`--custom-profile-list`, `--custom-profile-add`, `--custom-profile-remove`, `--custom-profile-test`, `--custom-profile-export`, `--custom-profile-import`, `--custom-profile-reset`). Stored locally in `%LOCALAPPDATA%\AntigravityDnsUnlocker\custom-profiles.json` (up to 32 profiles, `https://` domain URLs only, 0–4 public IPv4 pins).

</details>

---

## Built-in Patcher

The **Patch** tab (and `--patcher-*` CLI) addresses local client-side region checks independently of the DNS bridge:

- **Three independent targets:**
  - **Antigravity** (`resources\bin\language_server*.exe`, complete 4-site rule `antigravity-ls-region-241-x64` for `2.40+/2.41+` plus universal fallback `antigravity-ls-field-rename` for future updates);
  - **Antigravity IDE** (`resources\app\out\main.js`, primary `antigravity-ide-region-js` + fallback `antigravity-ide-ineligible-js`, `product.json` version detection and `nameShort`-aware Electron JS cache cleanup);
  - **CLI (`agy`)** (`agy.exe`, complete 6-site rule `agy-cli-region-1530-x64` for `1.5.30+/1.5.31+` + universal fallback `agy-cli-field-rename`, automatic dual-copy sync of `~/.gemini/bin/agy.exe` and `%LOCALAPPDATA%\agy\bin\agy.exe`).
- **Safety, process preflight & isolation:** before applying or restoring a patch, checks running Antigravity processes (Desktop/Electron, `language_server`, IDE, `agy`, updater) and offers graceful close, re-check, or cancel without touching AGDNS or unrelated apps. Never touches NRPT, DoH, or `hosts`. Stores state in `%ProgramData%\AntigravityDnsUnlocker\patcher\` (`patcher-journal.json` with CAS, `patcher.lock`, SHA-256 backups with visible path and integrity verification before restore). Supports **Dry-Run**, rejects symlinks/reparse points, uses streaming SHA-256 for 268+ MiB binaries, and fails closed on unknown builds (`NoVerifiedRuleForBuild`).
- **Caveats:** patching signed third-party binaries removes their Authenticode signature until rollback; client updates mark status `StaleAfterUpdate`; never bypasses server `HTTP 403/500` or account limits.

---

## Diagnostics and Conflicts

<p align="center">
  <img src="assets/screenshots/diagnostics-en.png" width="275" alt="10-layer Doctor diagnostics showing foreign NRPT, port 53, browser Secure DNS, network, and journal">
  &nbsp;&nbsp;
  <img src="assets/screenshots/browser-inject-en.png" width="275" alt="Browser Inject overlay: Secure DNS detection and one-click auto-configuration">
  &nbsp;&nbsp;
  <img src="assets/screenshots/conflicts-en.png" width="295" alt="Active conflict resolution dialog with action preview and backup">
</p>
<p align="center"><sub>10-layer Doctor diagnostics, reversible Browser Inject overlay, and active network conflict resolution with pre-write backup.</sub></p>

- **L1–L5 Layered Diagnostics & 10-Layer Doctor (`F6`):** separates DoH/DNS (**L1**), Windows policy (**L2**), TLS SNI (**L3**), and HTTP responses (**L4**, including `/sorry` anti-bot, `HTTP 429`, and `IP A ≠ IP B` mismatch).
- **Active Conflict Resolution (Resolve…):** previews actions before elevation and saves backups (`conflict-backup.json` / `conflict-user-backup.json`) that roll back automatically on disconnect.
- **Logs & Support Reports:** automatically redacts tokens, API keys, passwords, Windows usernames, and custom profile names; never transmits anything automatically.

| Software / Configuration | Interaction | AGDNS Behavior |
| --- | --- | --- |
| **Browser Secure DNS / built-in VPN** | Bypasses Windows NRPT and `hosts` | Inspects 16 Windows browsers and optionally applies reversible Browser Policy Inject (zero MITM/Root CA, auto-rollback on disconnect) |
| **VPN / TUN** (AmneziaVPN, Mihomo, sing-tun, WARP) | Captures traffic/DNS; kill switches block external DoH | Detects `Tunnel` adapters & kill switches; offers scoped `hosts` fallback (`DoH + TLS`) without disabling the kill switch |
| **Zapret / Zapret 2** (`winws.exe` / `winws2.exe`) | May interfere with provider DoH/HTTPS | Optionally adds provider entries to `exclude-user` via WAL transactions with backup and UAC support |
| **Windows Firewall** | `DefaultOutboundAction=Block` blocks DoH (443) / DNS (53) | Optionally adds scoped Allow rules; never disables explicit third-party Block rules (`HardPolicy`) |
| **GPO NRPT & local proxies** | Intercept target domains or dead `127.0.0.1` | Detects `NRPT_GPO_CONFLICT` / `DEAD_LOCAL_PROXY` / `AG_UNLOCKER_NRPT_V2` and cleans up only on consent with backup |

---

## Security, Recovery, and Rollback

Core invariants are defined in [`src/OWNERSHIP.md`](src/OWNERSHIP.md) (`INV-01`–`INV-12`):

- **Single writer and proven ownership:** only elevated `Engine.ps1` writes DNS policy under `operation.lock` (`SYSTEM`/`Administrators`). Restore removes only rules confirmed by `AgDns:<owner>`, journal entry, and canonical field fingerprint; foreign rules and user `hosts` lines stay untouched.
- **CAS journal and fail-closed recovery:** `state.json` writes atomically with SHA-256 CAS and monotonic `Generation`; corrupted journals fail closed.
- **Runtime integrity:** embedded scripts stage to a protected ACL directory verified against reparse points and SHA-256 before every PowerShell launch; `CheckRunningImage` compares the on-disk EXE against the running image.
- **Emergency recovery:** `--restore`, `--browser-inject-rollback`, `--recovery-instructions -`, and embedded `EmergencyRestore.ps1` (`--export-scripts`).

---

## Installation and Getting Started

> **Requirements:** Windows 11 x64 or Windows 10 x64 (`1809+`), Windows PowerShell 5.1, working CIM/WMI and `Dnscache`. **.NET 10 Windows Desktop is bundled inside the portable EXE** — no separate runtime install needed.

Release [`v1.2.4.2`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.2) is available as the portable `AGDNS-1.2.4.2-win-x64.exe` and `AGDNS-1.2.4.2-win-x64.zip`.

### Quick Start

1. Download the EXE (or ZIP) from the release page and verify its SHA-256 against the release `SHA256SUMS.txt`:
   ```powershell
   Get-FileHash .\AGDNS-1.2.4.2-win-x64.exe -Algorithm SHA256
   ```
2. If you downloaded the ZIP, extract it to a permanent user-writable folder such as `D:\Tools\AGDNS\`.
3. On first launch, Windows SmartScreen may show a warning because the binary is not signed with a paid Authenticode certificate: click **More info** → **Run anyway**.
4. On the **Test** tab, run a benchmark (7 primary + 10 reserve profiles, or add your own in **Settings → Custom DNS profiles**).
5. On the **Bridge** tab, select a provider and services (`Antigravity`, `Antigravity IDE`, `CLI (agy)`, `Gemini Desktop`, `Browser`), click **Connect bridge**, and approve UAC.
6. If **Browser** is enabled and Secure DNS is detected, click **Auto-configure** in the Browser overlay to get a green ✓. Optionally open **Patch**, run **Dry-Run**, and apply if matched.

### Upgrading and Clean Removal

- **Upgrading from `1.2.0`–`1.2.4.1` to `1.2.4.2`:** download and verify `AGDNS-1.2.4.2-win-x64.exe` (or update in-place from **Info**). Starting with `1.2.4.2`, auto-updates check every 6 hours using `ETag` plus a rate-limit-free `github.com` web fallback (surviving GitHub API `403`/`429`), and **Settings → Update channel** lets you opt in to **Beta** ([guide (RU)](docs/BETA_AND_UPDATES_GUIDE.md)). If Antigravity or CLI was patched with `1.2.4`, open **Patch** and run **Restore original → Apply patch**. For manual replacement, disconnect the bridge in the old version, exit via tray, and replace the EXE.
- **From `1.1.0`:** disconnect the bridge in `1.1.0`, wait for restore, exit via tray, and replace the EXE manually.
- **Full removal:** click **Disconnect** (Windows DNS rules and Browser Inject policies roll back automatically) → restore patched files on **Patch** if needed → disable autostart in **Settings** → exit via tray → delete the EXE. **Never delete** `%ProgramData%\AntigravityDnsUnlocker\state.json` manually while a bridge is active.

<details>
<summary>Known limitations (SmartScreen, public DoH, Win10, protected directories)</summary>

- **Unsigned EXE (`NotSigned`):** `AGDNS.exe` is not signed with a paid Authenticode certificate, so Windows SmartScreen may warn on first launch. Verify `SHA256SUMS.txt` or build reproducibly from source ([`docs/RELEASE_SIGNING_GUIDE.md`](docs/RELEASE_SIGNING_GUIDE.md)).
- **Public SmartDNS providers:** free DoH availability and Google `/sorry` anti-bot challenges depend on the network and operator. Use **Settings → Custom DNS profiles** if public nodes degrade.
- **Platform scope (Windows 10 / ARM64):** targets Windows 11 x64 and Windows 10 x64 (`1809+`); ARM64 is unsupported. Windows 10 Plain DNS and `ALT_HOSTS_ACTIVE` paths are verified by offline automated tests.
- **Protected directories:** when run from `C:\Program Files\...` or a read-only folder (`TARGET_NOT_WRITABLE`), self-update downloads and verifies the release SHA-256 inside AGDNS and prompts to save the verified `AGDNS.exe` to a chosen folder.
- **Excluded components:** the test stand and experimental broker are excluded from Release EXE (`exit 3`).

</details>

---

## Building from Source

Requires **Windows 10/11 x64**, **Windows PowerShell 5.1**, and **.NET SDK 10.0.402** (or newer patch in the `10.0.4xx` band per [`global.json`](global.json)). No third-party NuGet packages are used.

```powershell
# Build Release portable EXE (win-x64, self-contained, single-file)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\app\Build.ps1

# Verify version and embedded script integrity
.\src\.work\build\AGDNS.exe --version | Out-Host
.\src\.work\build\AGDNS.exe --verify-scripts | Out-Host
```

Output is written to `src\.work\build\AGDNS.exe`. Release builds for `1.2.4` are deterministic (`Deterministic=true`, `PathMap`) and use `PublishTrimmed=true`, `TrimMode=full` (application assembly rooted), `SatelliteResourceLanguages=en;ru`, single-file compression, and selective ReadyToRun (`PublishReadyToRun=true`, `PublishReadyToRunComposite=false` for hot startup assemblies).

```powershell
# Offline verification suites (non-admin safe)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode FAST
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD

# Read-only CLI diagnostics
.\src\.work\build\AGDNS.exe --profiles-list | Out-Host
.\src\.work\build\AGDNS.exe --custom-profile-list | Out-Host
.\src\.work\build\AGDNS.exe --doctor | Out-Host
.\src\.work\build\AGDNS.exe --browser-detect | Out-Host
.\src\.work\build\AGDNS.exe --benchmark --no-history | Out-Host
.\src\.work\build\AGDNS.exe --patcher-scan | Out-Host
```

See [`docs/BUILD.md`](docs/BUILD.md) and [`docs/TESTING.md`](docs/TESTING.md) for packaging, reproducibility, and test gates.

---

## Version History

| Version | Date | Highlights |
| --- | --- | --- |
| **1.2.4.2** | 2026-12-16 | 1-click auto-update (`UpdateBanner`, 6h ETag check, rate-limit-free `github.com` web fallback, verified save-copy for read-only folders), opt-in **Stable / Beta** channel (main-repo GitHub Pre-Releases + explicit Beta → Stable return), NRPT/DoH race & `Browser Inject` UAC fixes, rotating SNI pools, and expanded `Doctor` diagnostics (`IPv6`, `cloudcode-pa`) ([release notes (RU)](docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md), [beta guide (RU)](docs/BETA_AND_UPDATES_GUIDE.md)). |
| **1.2.4.1** | 2026-12-16 | Resilient patcher for **Antigravity 2.41+**, **IDE**, and **CLI (`agy` 1.5.30+)** with universal fallback rules, running-process preflight dialog before patch/restore, transparent SHA-256 backups, redacted error diagnostics, and portable launch resilience (ZIP/UNC/read-only notice, `%LOCALAPPDATA%` fallback, monitor recentering, locale defaults) ([v1.2.4.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.1), [release notes](docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md)). |
| **1.2.4** | 2026-12-14 | Reversible **Browser Policy Inject** for 16 Windows browsers (Chromium HKLM, Firefox Smart Split + `CityHash64`, Opera closed-process atomic `Local State`, built-in VPN detection), **14 Google/AI NRPT suffixes**, honest green `Verified` Browser tile, embedded **`AGDNS Sans`** typography (SIL OFL 1.1), and 96–192 DPI UI polish ([v1.2.4](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4), [release notes](docs/v1.2.4/RELEASE_NOTES_1.2.4.md)). |
| **1.2.3** | 2026-12-13 | Resilient fail-closed patcher signatures for Antigravity `2.40+` & CLI (`agy`) `1.5.30+`, instant post-mutation UI refresh, progressive 230–300 MB scan, admin-mode `Google LLC` support, cross-PC discovery, and fixed GitHub updater ([v1.2.3](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3)). |
| **1.2.2** | 2026-12-09 | Audited 17-profile catalog (7 + 10), custom DNS/DoH profiles, L1–L5 diagnostics with `/sorry` and `HTTP 429`, CLI `1.5.25+`, Zapret WAL, redesigned Info tab with offline changelog, `0%` idle CPU ([v1.2.2](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.2), [release notes](docs/v1.2.2/RELEASE_NOTES_1.2.2.md)). |
| **1.2.1** | 2026-12-04 | Unified `BridgeVerified` state & tray sync, Antigravity IDE 2.9+ & `CLI (agy --hub)` patcher, NRPT/`hosts`/Firewall rollback fixes, Zapret 2, and trimmed + selective ReadyToRun build ([v1.2.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.1)). |
| **1.2.0** | 2026-12-02 | Built-in Patcher (Antigravity / IDE / CLI), 3-tier failover, active conflict resolution, scoped `hosts` fallback, Windows 10 (1809+) support, 5-tab UI ([v1.2.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.0)). |
| **1.1.0** | 2026-10-26 | Renamed to AGDNS, independent service scopes, Doctor, Schema 2 journal, elevated autostart, config export/import ([v1.1.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.1.0)). |
| **1.0.0** | 2026-10-15 | Initial public release: scoped NRPT/DoH bridge, provider benchmarks, tray, autostart, RU/EN ([v1.0.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.0.0)). |

---

## Documentation

| Users | Developers & Auditors |
| --- | --- |
| [Русский README](README.md) | [Documentation Index (RU)](docs/INDEX.md) |
| [Changelog (RU)](CHANGELOG.md) | [Architecture & File Map (RU)](docs/ARCHITECTURE.md) |
| [v1.2.4.2 Release Notes (RU)](docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md) · [v1.2.4.1](docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md) · [v1.2.4](docs/v1.2.4/RELEASE_NOTES_1.2.4.md) | [Ownership Invariants & Bridge States](src/OWNERSHIP.md) |
| [Auto-Updates & Beta Channel (RU)](docs/BETA_AND_UPDATES_GUIDE.md) | [CLI, Paths & Environment (RU)](docs/INTERFACES.md) |
| [Release Verification & Signing (RU)](docs/RELEASE_SIGNING_GUIDE.md) | [Build (RU)](docs/BUILD.md) · [Testing (RU)](docs/TESTING.md) |
| [Security Policy (RU)](SECURITY.md) | [Browser Inject 1.2.4 Spec (RU)](docs/v1.2.4/PATCH_1_2_4_BROWSER_INJECT_SPEC.md) |
| [Compatibility Identifiers](docs/COMPATIBILITY-IDENTIFIERS.md) | [Module Contracts: Assisted](src/ASSISTED.md) · [Catalog](src/CATALOG.md) · [Probes](src/SCENARIO-PROBES.md) |
| [Attribution & Licenses](docs/ATTRIBUTION.md) | — |

---

## License and Links

- **License:** [MIT License](LICENSE). Provided as-is without warranty; the project does not control third-party DNS providers or external service availability.
- **Repository & Issues:** [GitHub](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS) · [Report a bug](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/issues/new/choose) · [Security](SECURITY.md)
- **Project updates:** [Telegram — Sexelysium](https://t.me/sexelysium)
