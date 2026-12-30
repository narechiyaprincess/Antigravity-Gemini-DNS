<p align="center">
  <img src="assets/brand/readme-hero-1.2.5-en.png" alt="AGDNS 1.2.5 — Selective DNS/DoH Bridge, Built-in Patcher, Browser Inject, and Local Beta Center for Windows 10/11 x64" width="100%">
</p>

<p align="center">
  <a href="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/latest"><img src="https://img.shields.io/badge/stable-v1.2.5.1-4D8EFF?style=for-the-badge&labelColor=0D1322" alt="Stable v1.2.5.1"></a>
  <img src="https://img.shields.io/badge/Windows-10%20(1809%2B)%20%2F%2011%20x64-1E293B?style=for-the-badge&logo=windows&logoColor=60A5FA&labelColor=0D1322" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/.NET%2010-Portable%20EXE-34D399?style=for-the-badge&labelColor=0D1322" alt="Portable EXE">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-F58A42?style=for-the-badge&labelColor=0D1322" alt="MIT License"></a>
  <a href="https://t.me/sexelysium"><img src="https://img.shields.io/badge/Telegram-@sexelysium-26A5E4?style=for-the-badge&logo=telegram&logoColor=white&labelColor=0D1322" alt="Telegram Sexelysium"></a>
</p>

<p align="center">
  <b>AGDNS</b> is a portable Windows x64 tool for benchmarking DNS/DoH providers, routing selected domains through Windows, diagnosing 16 browser families and checking local Antigravity installations.<br>
  Browser policies can affect all sites in the selected browser. Review the scope before applying them.
</p>

<p align="center">
  <a href="README.md">Русский</a> · <b>English</b>
</p>

<p align="center">
  <a href="#whats-new-in-1251">New in 1.2.5.1</a> ·
  <a href="#supported-services-and-scopes">Services</a> ·
  <a href="#browser-detection-and-browser-inject">Browser Inject</a> ·
  <a href="#dnsdoh-profiles">Profiles</a> ·
  <a href="#built-in-patcher">Patcher</a> ·
  <a href="#diagnostics-and-conflicts">Diagnostics</a> ·
  <a href="#installation-and-getting-started">Usage</a> ·
  <a href="#building-from-source">Build</a>
</p>

<p align="center">
  <img src="assets/brand/readme-showcase-1.2.5-en.png" alt="AGDNS 1.2.5 native UI: Bridge, built-in Patcher, and Settings with local Beta Center" width="100%">
</p>
<p align="center"><sub>Native AGDNS 1.2.5 UI with embedded <b>AGDNS Sans</b> typography: Bridge with 5 independent service toggles, built-in Patcher (including CLI agy 1.6.4+), and Settings with the local Beta Center.</sub></p>

---

## What's New in 1.2.5.1

> **Release 1.2.5.1 (2026-12-30).** Refreshed built-in DNS catalog `2026.12.28.1` (5 primary + 7 reserve, observations dated 2026-12-28) and hotfix `H01`–`H60+`. [1.2.5.1 notes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5.1/RELEASE_NOTES_1.2.5.1.md).

- Added official MagicDNS backup RU-relay **`ru.magicdns.ru`** (`170.168.16.84`, `P31`) to the experimental reserve pool (`8/8` HTTP/2 OK, `gemini/app` -> HTTP 200, no `AAAA`/`HTTPS`).
- Completely removed excluded untrusted DNS entries from the built-in catalog (historical slots `P5`/`P14` are not reused); updated `retired` (`17`) and `pending` (`14`, adding declined `dns.keyoneday.ru` and `dns.gonestore.ru`). All 12 active profiles carry `LIMITED_EVIDENCE`.
- **Hotfix `H01`–`H60+`:** Beta Center and diagnostics hardening (`LastWriteError`, `LastOk`/`LastRefusal`, report redaction, `H46` focus/scroll), `SaveFailed` stop-notice retention (`H14`), `Lang.cs` duplicate key fix, `PatcherJournal` hardening (reparse/`*.agdns.prev`/bounded reads), `CustomProfilesForm` dirty-switch and 192 DPI `lblStatus` layout fix, `DarkListBox` accessibility, and shared install paths (`H40`).
- **Warning:** **`dns.malw.link` (`P1`)** TLS certificate expires **`2027-01-08`** (kept in reserve pending owner decision).
- **Verification status:** no `VERIFIED` claims for `1.2.5.1`. `Ownership.Doc.Tests.ps1` (`PASS 6`, `140` codes), `Lang.cs` parity (`1405` pairs, `0` duplicates), read-only CLI probes, fresh targeted `--ui-smoke 4/4` (`ru`/`en` × `96/192` DPI, complementing H51's `10/10` `ui-final`), and H50 Playwright (`6/6`) completed. `--self-test`, `FAST`, `STANDARD`, and `run_engine_ps_tests.ps1` await a disposable isolated non-admin profile or CI (`WAIT`).

## What's New in 1.2.5

> **Release 1.2.5 (2026-12-25).** Choose individual tools in **Settings → Beta features**. AGDNS updates stay on the stable channel.

| Area | What's new in 1.2.5 |
| --- | --- |
| **Local beta features** | Off by default, grouped into **Safe** and **Advanced**. Open **Settings and diagnostics** to choose servers, check the connection or save a report. The direct-connection amber notice stays hidden while the master switch is off. The browser extension experiment is deferred (only **Earlier installs** remains to remove old files and unlink). [Guide and limitations (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BETA_AND_UPDATES_GUIDE.md). |
| **Patcher** | Full **CLI (`agy`) 1.6.4+** support (`rcx-nop1..nop8` Go alignment-NOP variants match all 6 `agy-cli-region-1530-x64` sites across updates without falling back to field rename), verified non-elevated Medium-IL version probe (linked UAC token / `SAFER`) so `Google LLC`-signed `agy.exe` versions resolve even when AGDNS runs as administrator, concise fallback rule labels, and sequential background scanning to lower peak RAM. Verifies version, file, rule and the full copy plan (expected-destination SHA-256 CAS on every write attempt). Fallback rules or copies surface `PATCH_APPLIED_PARTIAL`. After a crash followed by a client update, old backups are never written over the newer build (`STALE_AFTER_UPDATE`), and a `Google LLC` signature alone no longer permits writes on unknown versions. |
| **DNS ownership & rollback** | Stale-rule cleanup on `Absent`/`Restored` requires a matching journal fingerprint. DoH template equality normalizes scheme/host/`:443` while preserving path and query case; `hosts` rollback preserves mixed lines, duplicates and line endings; NRPT `PartialStrip` rollback verifies the full rule snapshot. |

## What's New in 1.2.4

> [!TIP]
> **AGDNS 1.2.4** introduced browser diagnostics and per-browser configuration for Google services.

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
- Offers **Browser Inject** for supported browsers. Review browser-wide changes and restart requirements.
- Includes an **independent built-in Patcher** for local client-side region checks in Antigravity, Antigravity IDE, and CLI (`agy`).
- Records ownership and backups for rollback. Review any conflicts before approving changes.

> [!NOTE]
> Bridge status reflects the probes that ran. Verify actual browser access and account availability separately.

---

## Supported Services and Scopes

All five toggles on the **Bridge** tab are independent (at least one must be selected). Exact domain lists come from [`src/app/profiles.json`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/app/profiles.json):

| UI Toggle | CLI Flag | Target Domains / NRPT Namespaces | Purpose |
| --- | --- | --- | --- |
| **Antigravity** | `--antigravity` | `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`, `aicode.googleapis.com`, `cloudcode-pa.googleapis.com` | Antigravity API |
| **Antigravity IDE** | `--ide` | Shares `EffectiveCore` exact hosts | Antigravity IDE desktop app |
| **CLI (`agy`)** | `--cli` | Shares `EffectiveCore` exact hosts | `agy` command-line client |
| **Gemini Desktop** | `--gemini` / `--gemini-desktop` | `gemini.google.com`, `geminiweb-pa.clients6.google.com` | Gemini desktop and web client |
| **Browser** | `--browser` | **14 zones:** `.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net` | Google / Gemini / AI Studio / Antigravity / DeepMind / NotebookLM / Jules / Labs in browsers + reversible Browser Inject |

`Antigravity`, `Antigravity IDE`, and `CLI (agy)` share the core exact host set (`EffectiveCore`), avoiding redundant UAC reconnects when toggling among them and preserving `1.1.0` journal compatibility (`JC-1`).

---

## Browser detection and Browser Inject

Secure DNS can bypass Windows rules. AGDNS lists 16 browser families. Arc is diagnostic only. The other 15 have configuration paths with varying test coverage. Use `--browser-detect` and review each selected browser.

| Browser Family | Supported Browsers | Injection Mechanism | Restart | Rollback |
| --- | --- | --- | --- | --- |
| **Chromium** | Chrome, Edge, Brave, Yandex, Vivaldi, Chromium, Thorium | Machine policy disables browser DoH across sites. Chromium and Thorium share a policy root. | Check policy and restart if requested | Restore owned values and inspect remaining policies |
| **Gecko** | Firefox and Floorp via registry, Waterfox, Zen and LibreWolf via `policies.json` | Smart Split merges exclusions. Direct mode disables DoH more broadly. | Restart | Check exclusions and any existing policies |
| **Opera** | Opera, GX, Air | Changes `dns_over_https.mode` in Local State | Close the selected installation before applying or reverting | Restore the previous value while preserving unrelated edits |
| **Built-in VPNs** | Edge Secure Network, Opera VPN, Brave VPN, Yandex Protect / DNSCrypt | Detected cleanly in Doctor and Browser overlay (`BROWSER_BUILTIN_VPN_ACTIVE`) with clear guidance | — | Never silently toggled |

> No MITM or root CA. Disconnect requests rollback. If a browser is open, UAC is cancelled, or a policy has changed, inspect the result and retain the backup. A policy write alone does not establish site access.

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
2. **Provider trust.** Network probes include DNS queries for service and control names such as `www.microsoft.com`, plus TLS and HTTP checks. The provider can return proxy addresses.
3. **Atomic elevated apply.** Elevated `Engine.ps1` acquires exclusive `operation.lock`, re-verifies the provider and route, writes intent to `state.json`, creates owned NRPT (`AgDns:<owner>`) and DoH entries, flushes the Windows DNS cache, and confirms live Windows resolver answers.
4. **Route monitoring and verified status.** AGDNS watches Wi-Fi/Ethernet and VPN route changes, re-verifies an active bridge on startup and network transitions, and shows green status (**Bridge connected**) only after confirmed DNS, TLS, and route checks.

---

## DNS/DoH Profiles

<p align="center">
  <img src="assets/screenshots/benchmark-en.png" width="265" alt="v1.2.5 Test tab screenshot (catalog 2026.12.24.1; v1.2.5.1 ships 5 primary and 7 reserve DoH profiles)">
  &nbsp;&nbsp;
  <img src="assets/screenshots/settings-en.png" width="265" alt="Settings tab (v1.2.5): startup, tray, animations, browser selection, custom DNS profiles">
  &nbsp;&nbsp;
  <img src="assets/screenshots/info-en.png" width="265" alt="Info tab (v1.2.5): offline changelog, GitHub update check">
</p>
<p align="center"><sub>Screenshots from v1.2.5 (v1.2.5.1 catalog <code>2026.12.28.1</code> adds the 7th reserve profile, <code>ru.magicdns.ru</code>). Test tab, Settings with custom profiles, and Info tab with built-in offline changelog.</sub></p>

### Built-in Catalog (`2026.12.28.1`)

- **Primary pool (5)**
  - **3 standard (Tier A):** `free.pereval.top` *(default)*, `dns.bezmezhau.com`, `sync.bezmezhau.com`;
  - **2 experimental (Tier B):** `dns.magicdns.ru`, `luma.dagami.ru`.
- **Reserve pool (7 distinct-purpose profiles, expandable):** `dns.zapret.moe`, `dns.malw.link` *(reserve due to SNI-proxy timeouts, `AAAA` leaks, and direct Google answers on `aicode`/`cloudcode-pa`/`antigravity-pa`/`antigravity`)*, `pereval.portbuddy.tech` *(legacy Pereval alias)*, `dns.dagami.ru` *(separate RU ingress, `91.218.247.249`)*, `api.magicinfo.art-rpc` *(alt domain + `/rpc` path)*, `dns.magicdns.ru-8443` *(port `:8443`)*, `ru.magicdns.ru` *(MagicDNS backup RU-relay, `170.168.16.84`, weaker than primary nodes)*.
- **Test** uses a 25–65 second GUI budget depending on the number of profiles. `/sorry` and HTTP 429 affect ranking. Check availability from your network.

<details>
<summary>Retired entries (17) and Custom DNS/DoH Profiles</summary>

- **Retired (`17` entries):** `xbox-dns.ru`, `dns.comss.one`, `dns.wlrus.cfd`, `d.webshiftvpn.ru`, `5u35p8m9i7.cloudflare-gateway.com` *(truncated Cloudflare Gateway tenant with proxy timeouts and `AAAA`/`HTTPS` leaks)*, `doh.dagami.ru` and `doh.dagami.ru-2053` *(repeated TLS EOF/timeouts on `31.76.52.235`)*, duplicate clones `ad.dagami.ru` / `api.magicinfo.art` / `api.magicinfo.art-8443`, and `geohide.ru` / `astracat` / `dns.commonnet.work` nodes. IDs are never reused; an already active retired bridge stays visible and disconnectable.
- **Custom DNS/DoH Profiles:** manage in **Settings → Custom DNS profiles** or via CLI (`--custom-profile-list`, `--custom-profile-add`, `--custom-profile-remove`, `--custom-profile-test`, `--custom-profile-export`, `--custom-profile-import`, `--custom-profile-reset`). Stored locally in `%LOCALAPPDATA%\AntigravityDnsUnlocker\custom-profiles.json` (up to 32 profiles, `https://` domain URLs only, 0–4 public IPv4 pins).

</details>

---

## Built-in Patcher

The **Patch** tab (and `--patcher-*` CLI) addresses local client-side region checks independently of the DNS bridge:

- **Three independent targets:**
  - **Antigravity** (`language_server*.exe`). Recheck compatibility for each build.
  - **Antigravity IDE** (`resources\app\out\main.js`, primary `antigravity-ide-region-js` + fallback `antigravity-ide-ineligible-js`, `product.json` version detection and `nameShort`-aware Electron JS cache cleanup);
  - **CLI** (`agy.exe`). Check the primary installation and any additional copies before proceeding.
- **Before applying**, close the client and check each target and backup. Storage may be per user or machine. Unversioned builds fail closed (`UnknownVersion`) even when signed by `Google LLC`. After an interrupted operation, retain the journal and backups.
- **Limits.** Changing a signed file invalidates its signature. An update may make a backup obsolete. Local changes cannot guarantee account or model access.

---

## Diagnostics and Conflicts

<p align="center">
  <img src="assets/screenshots/diagnostics-en.png" width="275" alt="10-layer Doctor diagnostics showing foreign NRPT, port 53, browser Secure DNS, network, and journal">
  &nbsp;&nbsp;
  <img src="assets/screenshots/browser-inject-en.png" width="275" alt="Browser Inject overlay: Secure DNS detection and one-click auto-configuration">
  &nbsp;&nbsp;
  <img src="assets/screenshots/conflicts-en.png" width="295" alt="Active conflict resolution dialog with action preview and backup">
</p>
<p align="center"><sub>v1.2.5 screenshots: 10-layer Doctor diagnostics, reversible Browser Inject overlay, and active network conflict resolution with pre-write backup.</sub></p>

- **L1–L5 Layered Diagnostics & 10-Layer Doctor (`F6`):** separates DoH/DNS (**L1**), Windows policy (**L2**), TLS SNI (**L3**), and HTTP responses (**L4**, including `/sorry` anti-bot, `HTTP 429`, and `IP A ≠ IP B` mismatch).
- **Conflict resolution** previews changes and uses backups. `hosts` rollback preserves mixed lines, duplicates, order, BOM and line endings; NRPT `PartialStrip` and DoH rollback verify the full policy snapshot and case-sensitive path/query.
- **Support**. Review the redacted report before sharing. Omit tokens, personal paths and raw logs.

| Software / Configuration | Interaction | AGDNS Behavior |
| --- | --- | --- |
| **Browser Secure DNS / VPN** | The browser may use a different resolver | Detect the configuration and verify the actual route after any change |
| **VPN / TUN** (AmneziaVPN, Mihomo, sing-tun, WARP) | Captures traffic/DNS; kill switches block external DoH | Detects `Tunnel` adapters & kill switches; offers scoped `hosts` fallback (`DoH + TLS`) without disabling the kill switch |
| **Zapret / Zapret 2** (`winws.exe` / `winws2.exe`) | May interfere with provider DoH/HTTPS | Optionally adds provider entries to `exclude-user` via WAL transactions with backup and UAC support |
| **Windows Firewall** | `DefaultOutboundAction=Block` blocks DoH (443) / DNS (53) | Optionally adds scoped Allow rules; never disables explicit third-party Block rules (`HardPolicy`) |
| **GPO NRPT & local proxies** | Intercept target domains or dead `127.0.0.1` | Detects `NRPT_GPO_CONFLICT` / `DEAD_LOCAL_PROXY` / `AG_UNLOCKER_NRPT_V2` and cleans up only on consent with backup |

---

## Security, Recovery, and Rollback

Core invariants are defined in [`src/OWNERSHIP.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/OWNERSHIP.md) (`INV-01`–`INV-12`):

- **DNS ownership.** Elevated `Engine.ps1` uses `operation.lock` and a journal to identify owned policy. Before resolving a conflict, preserve the current configuration. Check third-party rules and mixed `hosts` entries after rollback.
- **CAS journal and fail-closed recovery:** `state.json` writes atomically with SHA-256 CAS and monotonic `Generation`; corrupted journals fail closed.
- **Runtime integrity:** embedded scripts stage to a protected ACL directory verified against reparse points and SHA-256 before every PowerShell launch; `CheckRunningImage` compares the on-disk EXE against the running image.
- **Emergency recovery:** `--restore`, `--browser-inject-rollback`, `--recovery-instructions -`, and embedded `EmergencyRestore.ps1` (`--export-scripts`).

---

## Installation and Getting Started

> **Requirements:** Windows 11 x64 or Windows 10 x64 (`1809+`), Windows PowerShell 5.1, working CIM/WMI and `Dnscache`. **.NET 10 Windows Desktop is bundled inside the portable EXE** — no separate runtime install needed.

Download the [latest stable release](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/latest). Use the downloaded ZIP name below. The published catalog may differ from this checkout.

### Quick Start

1. Download the portable ZIP and `SHA256SUMS.txt` from the same release. Compare the ZIP hash with the matching line. The ZIP hash does not verify a standalone EXE.
   ```powershell
   Get-FileHash -LiteralPath (Read-Host 'ZIP file path') -Algorithm SHA256
   ```
2. If you downloaded the ZIP, extract it to a permanent user-writable folder such as `D:\Tools\AGDNS\`.
3. If verification fails or the origin is unclear, stop before launching.
4. On the **Test** tab, run a benchmark (5 primary + 7 reserve profiles, or add your own in **Settings → Custom DNS profiles**).
5. On the **Bridge** tab, select a provider and services (`Antigravity`, `Antigravity IDE`, `CLI (agy)`, `Gemini Desktop`, `Browser`), click **Connect bridge**, and approve UAC.
6. For browsers, review the scope and verify the actual result after restart. The independent patcher has a dry run.

### Upgrading and Clean Removal

- **Upgrade after release.** Check **Info** for stable updates. For manual replacement disconnect the old bridge, verify rollback and exit from the tray first. Keep patch backups across upgrades.
- **From `1.1.0`:** disconnect the bridge in `1.1.0`, wait for restore, exit via tray, and replace the EXE manually.
- **Removal**. Disable local services, verify browser and bridge rollback, review patch recovery, disable autostart and exit from the tray before deleting the executable. Keep journals during recovery.

<details>
<summary>Known limitations (SmartScreen, public DoH, Win10, protected directories)</summary>

- **Unsigned EXE (`NotSigned`):** `AGDNS.exe` is not signed with a paid Authenticode certificate, so Windows SmartScreen may warn on first launch. Verify `SHA256SUMS.txt` or build reproducibly from source ([`docs/RELEASE_SIGNING_GUIDE.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/RELEASE_SIGNING_GUIDE.md)).
- **Public SmartDNS providers:** free DoH availability and Google `/sorry` anti-bot challenges depend on the network and operator. Use **Settings → Custom DNS profiles** if public nodes degrade.
- **Platform scope (Windows 10 / ARM64):** targets Windows 11 x64 and Windows 10 x64 (`1809+`); ARM64 is unsupported. Windows 10 Plain DNS and `ALT_HOSTS_ACTIVE` paths are verified by offline automated tests.
- **Protected directories:** when run from `C:\Program Files\...` or a read-only folder (`TARGET_NOT_WRITABLE`), self-update downloads and verifies the release SHA-256 inside AGDNS and prompts to save the verified `AGDNS.exe` to a chosen folder.
- **Excluded components:** the test stand and experimental broker are excluded from Release EXE (`exit 3`).

</details>

---

## Building from Source

Requires **Windows 10/11 x64**, **Windows PowerShell 5.1**, and **.NET SDK 10.0.402** (or newer patch in the `10.0.4xx` band per [`global.json`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/global.json)). No third-party NuGet packages are used.

```powershell
# Build Release portable EXE (win-x64, self-contained, single-file)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\app\Build.ps1

# Verify version and embedded script integrity
.\src\.work\build\AGDNS.exe --version | Out-Host
.\src\.work\build\AGDNS.exe --verify-scripts | Out-Host
```

Output is written to `src\.work\build\AGDNS.exe`. Release builds for `1.2.5.1` are deterministic (`Deterministic=true`, `PathMap`) and use `PublishTrimmed=true`, `TrimMode=full` (application assembly rooted), `SatelliteResourceLanguages=en;ru`, single-file compression, and selective ReadyToRun (`PublishReadyToRun=true`, `PublishReadyToRunComposite=false` for hot startup assemblies).

```powershell
# Use an isolated disposable non-admin profile. See TESTING.md before running.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode FAST
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD

# Diagnostics. Doctor and benchmark make network requests. Scan can retire pending markers.
.\src\.work\build\AGDNS.exe --profiles-list | Out-Host
.\src\.work\build\AGDNS.exe --custom-profile-list | Out-Host
.\src\.work\build\AGDNS.exe --doctor | Out-Host
.\src\.work\build\AGDNS.exe --browser-detect | Out-Host
.\src\.work\build\AGDNS.exe --benchmark --no-history | Out-Host
.\src\.work\build\AGDNS.exe --patcher-scan | Out-Host
```

See [`docs/BUILD.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BUILD.md) and [`docs/TESTING.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/TESTING.md) for packaging, reproducibility, and test gates.

---

## Version History

| Version | Date | Highlights |
| --- | --- | --- |
| **1.2.5.1** | unpub. | DNS catalog `2026.12.28.1` (5 + 7, `P31` `ru.magicdns.ru`, `LIMITED_EVIDENCE`, observations dated 2026-12-28) and local hotfix `H01`–`H60+` (Beta Center, H14, `Lang.cs`, `PatcherJournal`, `CustomProfilesForm`, `DarkListBox`, H40, H51). Isolated profile tests are `WAIT`. [Notes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5.1/RELEASE_NOTES_1.2.5.1.md). |
| **1.2.5** | 2026-12-25 | Local Beta Center in Settings, **CLI (`agy`) 1.6.4** support (`rcx-nop1..nop8`), CAS patcher recovery, scoped `hosts`/NRPT/DoH rollback, and catalog `2026.12.24.1` (5 + 6). [Release notes (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5/RELEASE_NOTES_1.2.5.md). |
| **1.2.4.2** | 2026-12-16 | 1-click auto-update (`UpdateBanner`, 6h ETag check, rate-limit-free `github.com` web fallback, verified save-copy for read-only folders), opt-in **Stable / Beta** channel (main-repo GitHub Pre-Releases + explicit Beta → Stable return), NRPT/DoH race & `Browser Inject` UAC fixes, rotating SNI pools, and expanded `Doctor` diagnostics (`IPv6`, `cloudcode-pa`) ([release notes (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md)). |
| **1.2.4.1** | 2026-12-16 | Resilient patcher for **Antigravity 2.41+**, **IDE**, and **CLI (`agy` 1.5.30+)** with universal fallback rules, running-process preflight dialog before patch/restore, transparent SHA-256 backups, redacted error diagnostics, and portable launch resilience (ZIP/UNC/read-only notice, `%LOCALAPPDATA%` fallback, monitor recentering, locale defaults) ([v1.2.4.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.1), [release notes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md)). |
| **1.2.4** | 2026-12-14 | Reversible **Browser Policy Inject** for 16 Windows browsers (Chromium HKLM, Firefox Smart Split + `CityHash64`, Opera closed-process atomic `Local State`, built-in VPN detection), **14 Google/AI NRPT suffixes**, honest green `Verified` Browser tile, embedded **`AGDNS Sans`** typography (SIL OFL 1.1), and 96–192 DPI UI polish ([v1.2.4](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4), [release notes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.md)). |
| **1.2.3** | 2026-12-13 | Resilient fail-closed patcher signatures for Antigravity `2.40+` & CLI (`agy`) `1.5.30+`, instant post-mutation UI refresh, progressive 230–300 MB scan, admin-mode `Google LLC` support, cross-PC discovery, and fixed GitHub updater ([v1.2.3](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3)). |
| **1.2.2** | 2026-12-09 | Audited 17-profile catalog (7 + 10), custom DNS/DoH profiles, L1–L5 diagnostics with `/sorry` and `HTTP 429`, CLI `1.5.25+`, Zapret WAL, redesigned Info tab with offline changelog, `0%` idle CPU ([v1.2.2](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.2), [release notes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.2/RELEASE_NOTES_1.2.2.md)). |
| **1.2.1** | 2026-12-04 | Unified `BridgeVerified` state & tray sync, Antigravity IDE 2.9+ & `CLI (agy --hub)` patcher, NRPT/`hosts`/Firewall rollback fixes, Zapret 2, and trimmed + selective ReadyToRun build ([v1.2.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.1)). |
| **1.2.0** | 2026-12-02 | Built-in Patcher (Antigravity / IDE / CLI), 3-tier failover, active conflict resolution, scoped `hosts` fallback, Windows 10 (1809+) support, 5-tab UI ([v1.2.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.0)). |
| **1.1.0** | 2026-10-26 | Renamed to AGDNS, independent service scopes, Doctor, Schema 2 journal, elevated autostart, config export/import ([v1.1.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.1.0)). |
| **1.0.0** | 2026-10-15 | Initial public release: scoped NRPT/DoH bridge, provider benchmarks, tray, autostart, RU/EN ([v1.0.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.0.0)). |

---

## Documentation

| Users | Developers & Auditors |
| --- | --- |
| [Русский README](README.md) | [Documentation Index (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/INDEX.md) |
| [Changelog (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/CHANGELOG.md) | [Architecture & File Map (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/ARCHITECTURE.md) |
| [v1.2.5.1 Notes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5.1/RELEASE_NOTES_1.2.5.1.md) · [v1.2.5 (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5/RELEASE_NOTES_1.2.5.md) · [v1.2.4.2](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md) · [v1.2.4.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md) · [v1.2.4](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.md) | [Ownership Invariants & Bridge States](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/OWNERSHIP.md) |
| [Updates & Beta Features (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BETA_AND_UPDATES_GUIDE.md) | [CLI, Paths & Environment (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/INTERFACES.md) |
| [Release Verification & Signing (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/RELEASE_SIGNING_GUIDE.md) | [Build (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BUILD.md) · [Testing (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/TESTING.md) |
| [Security Policy (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/SECURITY.md) | [Browser Inject 1.2.4 Spec (RU)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/PATCH_1_2_4_BROWSER_INJECT_SPEC.md) |
| [Compatibility Identifiers](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/COMPATIBILITY-IDENTIFIERS.md) | [Module Contracts: Assisted](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/ASSISTED.md) · [Catalog](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/CATALOG.md) · [Probes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/SCENARIO-PROBES.md) |
| [Attribution & Licenses](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/ATTRIBUTION.md) | — |

---

## License and Links

- **License:** [MIT License](LICENSE). Provided as-is without warranty; the project does not control third-party DNS providers or external service availability.
- **Repository & Issues:** [GitHub](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS) · [Report a bug](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/issues/new/choose) · [Security](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/SECURITY.md)
- **Project updates:** [Telegram — Sexelysium](https://t.me/sexelysium)
