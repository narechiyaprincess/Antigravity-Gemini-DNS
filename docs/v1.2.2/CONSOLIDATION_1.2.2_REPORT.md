# AGDNS 1.2.2 — Финальный консолидированный отчёт (Consolidation & Engineering Hardening)

[Индекс](../INDEX.md) · [Аудит и baseline](AUDIT_AND_BASELINE.md#final-verdict) · [Findings и риски](FINDINGS_AND_RISKS.md#final-findings) · [Спецификация](DESIGN_AND_SPEC.md#frozen-scope) · [Roadmap и приёмка](ROADMAP_AND_ACCEPTANCE.md#implementation-blueprint)

> **Дата среза:** 8 декабря 2026 года (UTC)  
> **Решение о консолидации (Priority Override):** версии `1.2.2` и `1.2.3` объединены в единый релиз **1.2.2**; отдельная `1.2.3` отменена; ветка `1.3.0` (`F-025`, `F-030`, `OVR-01`–`OVR-07`) остаётся `OUT_OF_SCOPE`.  
> **Итоговый вердикт:** **`TECHNICALLY HARDENED CANDIDATE — READY FOR SEPARATE UI/UX POLISH PASS (NOT FINAL PUBLISH GO)`** (после глубокого предрелизного аудита 8 декабря 2026 года все 5 волн системного укрепления и +56 adversarial регрессионных проверок пройдены `PASS`: хостовый `STANDARD` 29/29, чистый гостевой Win11 `RELEASE` 29/29 с `SELF_TEST 3 882` / `ENGINE_PS 770` / `E2E_OFFLINE 437` / `UI_STRESS PASS`, полная нативная кампания Win11 `VS-21`/`VS-22`/`VS-23` 12/12 с реальным UAC и `-Nat`, `NoSystemDrift=true`, `HOST_ISOLATION_VERIFIED` и 4× побайтовая воспроизводимость EXE `19 752 559 B` `9D2EBC4E...`; нативная проверка Windows 10 остаётся `NOT VERIFIED` по указанию владельца; финальная публикация `RB-09` удерживается до прохождения отдельного прохода UI/UX polish и явной команды владельца).

---

## 0. Baseline, сохранность рабочего дерева и изоляция

До внесения изменений зафиксирован полный исходный срез в `.work/consolidation-122-baseline/`:
- Локальный репозиторий: ветка `master`, `HEAD = 4b121b50ae4355f9ffc10d5e89e71caca2aa9b44` (без remotes/tags), не модифицировался.
- Публичный GitHub (`https://github.com/narechiyaprincess/Antigravity-Gemini-DNS`): `main` и `v1.2.1` указывают на `95dbdc2a7c88399f49e9e3f330943dd3ab386ca7` (подтверждено read-only).
- Исходный манифест `tools/Write-SourceManifest.ps1`: 276 файлов, SHA-256 `26B774630772BF0BEE490B95AE1E67F588D8D7B46A93C4358D109F3D1AAD8FFA`.
- Восстановимый бэкап: `.work/consolidation-122-baseline/workspace-baseline-backup.zip` (`1 764 342 B`, SHA-256 `AA56F159DCA3155380F2A734BE46648B39C2EBF365DF7FEB205BCF3E0A07E51D`, проверено тестовым извлечением).
- Исключённые из публичной поставки пути: `donors/`, `.work/`, `src/.work/`, `_local/`, `bin/`, `obj/`, `*.pdb`, `*.pfx`, `*.key`, `*.exe`, `*.dll`.

---

## 1. Консолидированный Roadmap 1.2.2

| ID | Исх. версия | Приоритет | Статус | Доказательство состояния | Критерий приёмки / способ проверки |
|---|---|---|---|---|---|
| `IMP-01` | 1.2.2 | P0 | `BLOCKED` *(owner gate)* | Изолированный клон `.work/git-rc-1.2.2` поверх `95dbdc2a` собран (`FORBIDDEN_COUNT=0`, 301 файл из `src.zip` + docs); push/tag требуют явного разрешения владельца (`DEC-011`, `RB-09`). | Явное согласие владельца на commit/push/tag в публичный репозиторий. |
| `IMP-02` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | `SELF_TEST` **3819/3819** (`OFFLINE_WIRE_PASS 3819`), `UI_SCALE` 96–192 DPI RU/EN 10/10 PASS (вкл. фикс `DarkVScrollBar` на `1920×1440 @ 192 DPI`). | Win11 VM `RELEASE` 27/27 (`VS-01`). |
| `IMP-03` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | WAL Zapret (`Pending → Write → Applied`), `OriginalSha256`/`AppliedSha256`, merge-safe rollback проверены `OfflineTests.ConflictResolution.cs` + `ENGINE_PS`. | `SELF_TEST`, `ENGINE_PS` (`VS-02`, `VS-14`). |
| `IMP-04` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | Синхронизация парных копий `agy.exe` (`--sync-copies`, `--caller-profile`), `--patcher-self-test` отклонён в Release (`exit 3`). | `SELF_TEST`, `RELEASE_SIZE_AND_CLI` (`VS-03`, `VS-08`); нативный UAC — `VS-22`. |
| `IMP-05` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | Elevated Zapret через `Engine.ps1`/`EngineChannel` с SCM/ACL верификацией (`ZAPRET_INSTALLATION_UNVERIFIED`). | `ENGINE_PS`, `SELF_TEST` (`VS-02`, `VS-14`); нативная защищённая папка — `VS-21`. |
| `IMP-06` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | `Test-AltHostsBlockState`, hosts-aware `system-hosts` (`BUG-01`), `Strip-OwnedAltHostsLines` в `Invoke-Restore` (`BUG-03`), readback `hosts`/NRPT/Firewall. | `ENGINE_PS` (761/761), `SELF_TEST`, `E2E_OFFLINE` (`VS-05`, `VS-06`, `VS-15`). |
| `IMP-07` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | SCM tri-state, `proxy-ide-override`/`ag-unlocker-loopback`, неблокирующий `SupportReport`, возврат исходной вкладки, L1–L5 `LayerSummary` (`Doctor.cs`). | `SELF_TEST`, `ALL_CONTRACTS`, `UI_SMOKE_STATES` (`VS-10`, `VS-11`, `VS-17`). |
| `IMP-08` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | Полный кэш `UpdateChecker`, `INSUFFICIENT_DISK_SPACE` pre-check + точный `CanReplaceInPlace` reason (`BUG-05`), однократный stale elevated copy notice. | `SELF_TEST`, `OfflineTests.Consolidation122.cs` (`VS-09`, `VS-16`). |
| `IMP-09` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | Dual Run ownership check, `STARTUP_OPERATION_UNCONFIRMED`, user-scoped IPC v2 с DACL/MIC. | `ALL_CONTRACTS`, `REGISTRY_STAND`, `SELF_TEST` (`VS-13`); UIPI/SID — `VS-22`. |
| `IMP-10` | 1.2.2 | P1 | `VERIFIED_COMPLETE` | Трей-лог для NRPT и `ALT_HOSTS_ACTIVE`, failure-only `tgNotify`. | `SELF_TEST`, `UI_SURFACES` (`VS-12`, `VS-19`). |
| `IMP-11` | 1.2.2 | P1 | `VERIFIED_COMPLETE` | Сброс `Running`/таймера замера при fault/cancel, клавиатура резервного пула (`Enter`/`Space`/`End`). | `SELF_TEST`, `UI_SURFACES` (`VS-07`, `VS-19`). |
| `IMP-12` | 1.2.2 | P1 | `VERIFIED_COMPLETE` | `ConflictResolveForm` DPI, `RowKit` scale, отписка `DarkVScrollBar.Dispose`, `UI_STRESS` 0 утечек (`gdi=0.14`, `handles=-1.26`). | `UI_SCALE` 96–192, `UI_STRESS` (`VS-17`, `VS-20`). |
| `IMP-13` | 1.2.2 | P1 | `VERIFIED_COMPLETE` | Полный паритет RU/EN (`Lang.cs`, 128 кодов `Messages.cs`/`OWNERSHIP.md`, 22 профиля `noteEn`/`knownIssueEn`, `--help --en`, `CUSTOM_PROFILE_NOT_FOUND`). | `SELF_TEST`, `OWNERSHIP_DOC`, `E2E_OFFLINE` (`VS-03`, `VS-18`). |
| `IMP-14` | 1.2.2 | P0 | `VERIFIED_COMPLETE` | `test.ps1 -Mode STANDARD` 28/28 PASS, `Tripwire` selfcheck PASS, `HKCU\Software\AgDnsTest` safe cleanup, release CLI reject `exit 3`. | `STANDARD` (`VS-01`, `VS-03`, `VS-04`). |
| `IMP-15` | 1.2.2 | P0 | `VERIFIED_COMPLETE` *(publish held by owner)* | 3× побайтово идентичный Release EXE (`19 667 890 B`, SHA-256 `F4717255...` — хост, `src.zip`, чистая Win11 VM), Win11 `RELEASE` 27/27 PASS, Win11 native `VS-21`/`VS-22`/`VS-23` PASS + `HOST_ISOLATION_VERIFIED`; `RB-09` (Git publish) удерживается по решению владельца. | Отдельное разрешение владельца на `RB-09` (commit/tag/push). |
| `CON-01` (`F-029`) | 1.2.3 → 1.2.2 | P0 | `VERIFIED_COMPLETE` | Живая read-only аттестация всех 22 профилей + постоянные пользовательские DoH-профили (`CustomProfiles.cs`, `CustomProfilesForm.cs`, CLI `--custom-profile-*`, `custom-profiles.json`). | `SELF_TEST` (3819), `UI_SCALE`, `E2E_OFFLINE`, Win11 `RELEASE`. |
| `CON-02` | 1.2.3 → 1.2.2 | P0 | `VERIFIED_COMPLETE` | Многослойная модель L1–L5, детекция `/sorry` (`AntiBot`) и `HTTP 429` (`RateLimited`), понижение проблемных L4-профилей в ранжировании `Benchmark.cs`, `LayerSummary` в `Doctor.cs`. | `SELF_TEST`, `E2E_OFFLINE`, live `--doctor` check. |
| `CON-03` | 1.2.3 → 1.2.2 | P1 | `VERIFIED_COMPLETE` | `PatchRuleCatalog.FromJson` (`MinEngineVersion` fail-closed, `Provenance`, лимит 64), `PatcherNativeIo.ComputeSha256Safe` (`-41.9%` пиковый RAM `--patcher-scan`), clean-room правило **`agy-cli-eligibility-1525-x64`** (4/4 участка, смешанный twin-sync, подписанный fallback в `ApplyLocked`), чистые UI-логи и «Технические подробности» с полным экспортом по «Копировать». | `SELF_TEST` (`27f`), live read-only `--patcher-dry-run cli` (`4/4`, `DRY_RUN_READY`), Win11 `RELEASE` 27/27. |
| `F-025`, `F-030`, `OVR-01`–`OVR-07` | 1.3.0 | P2 | `OUT_OF_SCOPE` | Заморожены за пределами `1.2.2` по решению владельца и политике Visual Design Freeze. | Отдельное обсуждение 1.3.0. |

---

## 2. Матрица переноса задач бывшей 1.2.3

Версия **1.2.3 отменена**. Ни одна задача не потеряна молча — ниже учёт каждого элемента, ранее отнесённого к `1.2.3`:

| Задача бывшей 1.2.3 | Решение при консолидации | Фактический статус в 1.2.2 | Доказательство / привязка |
|---|---|---|---|
| `F-029` — Переаттестация 22 DNS-профилей | **Интегрировано в 1.2.2** | `VERIFIED_COMPLETE` *(одна сеть)* | `.work/consolidation-122-baseline/dns-attestation-22.json` (`2026-12-07T13:20:32Z`), см. §5. |
| `F-029` — Пользовательские DNS/DoH-профили и независимость от каталога | **Интегрировано в 1.2.2** | `VERIFIED_COMPLETE` | `CustomProfiles.cs`, `CustomProfilesForm.cs`, `MainForm.Settings.cs`, CLI `--custom-profile-*`, миграция legacy `CustomTemplate`/`CustomServers`. |
| Разделение L1–L5 и устранение ложноположительного зелёного (`/sorry`, HTTP 429, `ALT_HOSTS_ACTIVE`) | **Интегрировано в 1.2.2** | `VERIFIED_COMPLETE` | `Network.cs`, `EngineChannel.cs`, `Engine.ps1`, `Health.cs`, `Probing.cs`, `Program.cs`, `Benchmark.cs`, `Doctor.cs`, `UiKit.Benchmark.cs`. |
| Долгосрочная устойчивость правил патчера (`MinEngineVersion`, `Provenance`, потоковое хеширование) | **Интегрировано в 1.2.2** | `VERIFIED_COMPLETE` | `PatcherSpec.cs`, `PatcherJournal.cs`, `PatcherScanner.cs`, `PatcherExecutor.cs`. |
| Расширенные adversarial QA-сценарии (disk full, corrupt JSON, reparse, anti-bot, HTTP 429, foreign hosts lines) | **Интегрировано в 1.2.2** | `VERIFIED_COMPLETE` | `OfflineTests.Consolidation122.cs` (+58 проверок), `Engine.ConflictResolution.Tests.ps1` (Test #29). |
| Полевая матрица Win11 (`VS-21`–`VS-23`) на финальном SHA | **Выполнено на постоянном стенде (`RB-08`)** | **`VERIFIED_COMPLETE` (PASS)** | Прогон на `D:\AGDNS-TestStand` (UUID `2bf68517-f52e-4ed7-9273-2d6ab13b1ea3`) на точном EXE `F4717255...`: `RELEASE` 27/27 + `VS-21`/`VS-22`/`VS-23` + `NoSystemDrift=true` + `HOST_ISOLATION_VERIFIED`. |
| Чистая нативная проверка Windows 10 (1809+) + расширенный VPN/TUN/FakeIP/GPO/сон/soak | **Отложено по решению владельца (офлайн-тесты)** | `DEFERRED_BY_OWNER` *(offline PASS)* | Владелец запретил запуск Win10 VM в этом цикле; ветки Win10 Plain DNS / `ALT_HOSTS` полностью проверены офлайн (`MOCK`/`FIXTURE`). |

---

## 3. Архитектурный аудит и карта зависимостей

```mermaid
flowchart TD
  UI["WinForms UI (MainForm*.cs, UiKit*.cs, CustomProfilesForm.cs)"]
  CFG["Config & Stores (AppSettings.cs, CustomProfiles.cs, Catalog.cs, SignedCatalog.cs)"]
  CLI["CLI Dispatcher (Program.cs, PatcherCli.cs, CatalogCli.cs)"]
  DIAG["Diagnostics & Health (Doctor.cs, Health.cs, Benchmark.cs, ConflictResolver.cs, RouteWatcher.cs)"]
  NET["Read-Only Network (Network.cs, Probing.cs, NetworkWorker.cs, NetworkLifetime.cs, CertRevocation.cs)"]
  CHAN["Engine IPC & Staging (EngineChannel.cs, ScriptStore.cs, Recovery.cs, AssistedNative.cs)"]
  ENG["Single Policy Writer (Engine.ps1 — PowerShell 5.1)"]
  PATCH["Isolated Patcher (PatcherSpec/Scanner/Journal/Executor.cs)"]
  UPD["Self-Updater (UpdateChecker.cs)"]
  WIN["Windows OS (NRPT, DoH, hosts, Firewall, SCM, Task Scheduler, HKCU Run)"]

  UI --> CFG
  UI --> DIAG
  UI --> CHAN
  UI --> PATCH
  UI --> UPD
  CLI --> CFG
  CLI --> DIAG
  CLI --> CHAN
  CLI --> PATCH
  CLI --> UPD
  DIAG --> NET
  DIAG --> CHAN
  DIAG --> CFG
  CHAN --> NET
  CHAN --> ENG
  ENG --> WIN
  PATCH --> WIN
  UPD --> WIN
```

Ключевые архитектурные проверки аудита:
1. **Единственный writer DNS-политики (`INV-01`–`INV-12`):** `Engine.ps1` под `operation.lock` (`SYSTEM`/`Administrators` ACL); `CustomProfileStore` и `Patcher` физически изолированы от `state.json` (совместимость `JC-1` не нарушена).
2. **Устранены разрывы источников истины:**
   - `LiveDoctorProbe.Revision()` теперь инвалидируется при изменении `conflict-backup.json`, `RuntimeCatalog.EvidenceRevision` и `CustomProfileStore.Revision()`.
   - `ALT_HOSTS_ACTIVE` проверяется через hosts-aware `DnsQuery_W` (`system-hosts`, без флага `NO_HOSTS_FILE`) + живой L3/L4 `Program.Tls`.
   - `MainForm.State.cs` (`DiagnosisPassed`) принимает вердикт hosts-резолвера наравне с NRPT.
3. **Многопоточность и ресурсы:** `CustomProfileStore` использует per-user named `Mutex` с обработкой `AbandonedMutexException` и освобождением в `finally`; `PatcherNativeIo.ComputeSha256Safe` устранил лишние 268+ МиБ LOH-выделения; `--ui-stress` подтвердил отсутствие утечек GDI/USER/Handles.

---

## 4. Реестр обнаруженных дефектов и их устранения

| ID | Приоритет | Обнаруженный дефект | Корневая причина и файлы | Исправление | Регрессионный тест |
|---|---|---|---|---|---|
| `BUG-01` | P0 | `ALT_HOSTS_ACTIVE` диагностировался с флагом `DNS_QUERY_NO_HOSTS_FILE` (`0x40`), что искажало проверку резолвера; `DiagnosisPassed` принимал только NRPT-строку. | `Network.cs`, `NetworkWorker.cs`, `EngineChannel.cs`, `Engine.ps1`, `Health.cs`, `MainForm.State.cs` | Добавлен `Wire.SystemHostsQuery`/`Async` (`0x8` без `0x40`), IPC `system-hosts`/`system-hosts-batch`, `Get-SystemHostsAnswers`, `IHealthProbe.SystemHostsAnswers` и поддержка hosts-диагноза в `DiagnosisPassed`. | `OfflineTests.Consolidation122.cs` + `ENGINE_PS` |
| `BUG-02` | P0 | `Benchmark` и `Doctor` не отделяли L4 HTTP-отказы (`302 → /sorry/index`, `HTTP 429`) от чистого L3 TLS, допуская ложноположительный `Good`/`Best` для антибот-профилей. | `Program.cs`, `Probing.cs`, `Benchmark.cs`, `UiKit.Benchmark.cs`, `Doctor.cs` | Введён `ClassifyTlsHttpResponse` (`429 → TLS_OK_HTTP_429_RATELIMIT`), header-only `GET` после `HEAD 204/405/501` для `gemini.google.com` и `www.google.com`, L4-флаги `AntiBot`/`RateLimited`/`HttpWarning`, вердикты `AntiBot`/`RateLimited` и строгий запрет `Good`/`Best` для L4-деградированных профилей + `LayerSummary` в `Doctor`. | `OfflineTests.Consolidation122.cs` |
| `BUG-03` | P0 | `Invoke-Restore` без `conflict-backup.json` вызывал `Strip-AgdnsAltHostsLines`, удаляя все строки между маркерами `# AGDNS_ALT_HOSTS_BEGIN..END`, включая чужие пользовательские правки. | `src/app/Engine.ps1:2222` | Переведено на `Strip-OwnedAltHostsLines $orig $null`, сохраняющее посторонние строки пользователя. | `Engine.ConflictResolution.Tests.ps1` (Test #29) |
| `BUG-04` | P1 | `LiveDoctorProbe.Revision()` не учитывал изменения `conflict-backup.json`, `RuntimeCatalog` и пользовательских профилей, что допускало устаревший кэш диагностики. | `src/app/Doctor.cs` | В ревизию добавлены `Recovery.ReadConflictBackup()`, `RuntimeCatalog.EvidenceRevision` и `CustomProfileStore.Revision()`. | `OfflineTests.Consolidation122.cs` |
| `BUG-05` | P1 | `UpdateChecker` не проверял свободное место на диске до загрузки/применения; `MainForm.Info.cs` терял конкретную причину `CanReplaceInPlace` (`REPARSE_REJECTED`/`TARGET_MISSING`). | `src/app/UpdateChecker.cs`, `src/app/MainForm.Info.cs`, `src/app/Lang.cs` | Добавлен `HasSufficientDiskSpace` (`INSUFFICIENT_DISK_SPACE`) в `DownloadAndStageAsync` и `ApplyUpdateFromStage`; в UI проброшен точный `replaceReason` с RU/EN сообщениями. | `OfflineTests.Consolidation122.cs` |
| `BUG-06` | P1 | Код CLI `NOT_FOUND` отсутствовал в `CodeTable` (`Messages.cs`) и `src/OWNERSHIP.md` (поймано `E2E_OFFLINE` `T6_E02` и `OWNERSHIP_DOC`). | `Program.cs`, `CustomProfiles.cs`, `Messages.cs`, `Lang.cs`, `src/OWNERSHIP.md` | Заменён на самодокументированный `CUSTOM_PROFILE_NOT_FOUND` с полным RU/EN описанием в `Messages.cs`/`Lang.cs` и строкой в `OWNERSHIP.md`. | `OWNERSHIP_DOC` (6/6), `E2E_OFFLINE` `T6_E02`/`T6_E03`, `SELF_TEST` |
| `BUG-07` | P1 | `--patcher-scan` достигал пикового working set `1158.07 MiB` из-за чтения 268 МиБ `agy.exe` целиком в LOH при hash-only проверках (`HasVerifiedBackup`, `StoreBackup`, `TryReadTwinCliManifestVersion`, verify/rollback). | `PatcherJournal.cs`, `PatcherScanner.cs`, `PatcherExecutor.cs` | Добавлен потоковый `PatcherNativeIo.ComputeSha256Safe` (`SHA256.HashData(FileStream)` с теми же проверками reparse/handle/512 MiB). Пиковый RAM `--patcher-scan` снижен до **`672.72 MiB` (`-485.35 MiB`, `-41.9%`)**, время с `2922.67 мс` до `2598.18 мс`. | Phase 08 perf measurement + `SELF_TEST` |
| `BUG-08` | P0 | `CLI (agy) 1.5.25` определялся как `StaleAfterUpdate` / `NoVerifiedRuleForBuild` (3/4 совпадений): Google вынес 4-й участок в `authclient.checkFreeTierEligibility`, а в `ApplyLocked` отсутствовал подписанный fallback версии и смешанный twin-sync. | `PatcherSpec.cs`, `PatcherScanner.cs`, `PatcherExecutor.cs` | Добавлено clean-room правило `agy-cli-eligibility-1525-x64` (`4/4` уникальных участка, `15 B` без GC-указателей), устранено ложное `PartialPatchDetected` от соседнего правила, добавлены `TryReadSignedCliVersion` в `ApplyLocked` и автоподбор правила на копию в `SyncAdditionalCopiesApply`. | `OfflineTests.Patcher.cs` (`27f`, +8 проверок) + live `--patcher-dry-run cli` (`4/4`, `DRY_RUN_READY`) |
| `BUG-09` | P1 | Избыточный технический шум («нейрослоп»: сырые коды, тайминги `ms=`, лишние правила и `(полный отчёт — «Копировать»)`) в UI-окне логов и блоке «Технические подробности» патчера. | `MainForm.Logs.cs`, `MainForm.Patch.cs`, `MainForm.Main.cs`, `MainForm.Assisted.cs`, `MainForm.Benchmark.cs`, `MainForm.Health.cs`, `MainForm.Browser.cs`, `Lang.cs` | Введён `LogEvent(screenLine, rawLine)` с лаконичным отображением на экране и 100% сохранением сырых данных в `rawLogBuffer` / `CopyText` при нажатии «Копировать»; скрытие лишнего селектора правил патчера при `<= 1` совместимом правиле. | `SELF_TEST` (`3819/3819`), `MainForm.Seams.Tests.cs`, `UI_SCALE` 10/10 |
| `BUG-10` | P1 | На `1920×1440 @ 192 DPI` (Win11 VM `RELEASE` Run #1) `DarkVScrollBar.SyncFromTarget()` вычислял `maxScroll = 0` (`en@192 long: detailsScroll did not advance`) из-за неточного шага строки GDI `TextRenderer`. | `UiKit.Actions.cs`, `OfflineTests.cs` | В `DarkVScrollBar.SyncFromTarget()` шаг строки вычисляется по фактическому `GetPositionFromCharIndex` Win32 Edit (`y1 - y0`); усилен тест переполнения `longExtra` на `1920×1440 @ 192 DPI`. | Win11 VM `RELEASE` 27/27 PASS (все 10 `UI_SCALE` 96–192 DPI RU/EN) |
| `BUG-11` | P1 | После штатного патча AGDNS (`TRUST_E_BAD_DIGEST = 0x80096010`) UI пугал жёлтым «Подпись: нарушена» без издателя; `WinVerifyTrust` не задавал офлайн-флаги отзыва. | `PatcherSpec.cs`, `PatcherJournal.cs`, `PatcherScanner.cs`, `PatcherExecutor.cs`, `MainForm.Patch.cs`, `Lang.cs` | Введены `PatchSignatureState.InvalidatedByPatch`, извлечение издателя (`Google LLC`), `OrigSignatureState`/`OrigSigner` в журнале и офлайн-флаги `WTD_CACHE_ONLY_URL_RETRIEVAL \| WTD_REVOCATION_CHECK_NONE`. Показывается нейтральное «снята патчем AGDNS (Google LLC)» и «не применимо (JS)» для JS-целей. | `OfflineTests.Patcher.cs` (`27g`) + live `--patcher-scan` (`InvalidatedByPatch`, `Google LLC`) |
| `BUG-12` | P0 | `Antigravity IDE` отказывал во входе («account is ineligible»), пока AGDNS показывал зелёный «Патч применён» и «Связанный CLI: Патч применён»: переключение копий сохраняло автонайденный `agy\bin\agy.exe` в `settings.PatchCliPath` (отключая twin-sync), `ScanTarget` не проверял `AdditionalPaths` (`~/.gemini/bin/agy.exe --hub`), а `WithSiblingOverride` терял `AdmittedReceipt`/`CallerUserProfileOverride` при UAC. | `PatcherSpec.cs`, `PatcherScanner.cs`, `PatcherExecutor.cs`, `MainForm.Patch.cs`, `SupportReport.cs`, `Lang.cs` | Добавлены `AdditionalCopies` (`IsIdeHub`, `CanSyncCopies`), `ViewedCopyOverrides` и очистка избыточных автонайденных `settings.Patch*Path`; UI честно показывает «Патч не на всех копиях» / «Нужен патч CLI (.gemini)» и кнопку «Применить ко всем копиям»; `WithSiblingOverride` сохраняет `AdmittedReceipt` и `CallerUserProfileOverride`, а `Restore` откатывает пропатченные дополнительные копии. | `OfflineTests.Patcher.cs` (`27g`) + live `--patcher-scan` (`.gemini\bin\agy.exe` `Unpatched`, `IsIdeHub: true`, `CanSyncCopies: true`) |
| `BUG-13` | P1 | В UI логах тег `PATCH` не имел разделительного пробела в `rawLogBuffer`, строки `Подключение:`/`Connecting:` ошибочно получали `OK`, встречались сырые английские строки/дубли JSON, а `SupportReport` читал `RecentLogs` из экранного `logBox` вместо `rawLogBuffer`. | `MainForm.Logs.cs`, `MainForm.Patch.cs`, `MainForm.Assisted.cs`, `MainForm.Main.cs`, `MainForm.Info.cs`, `MainForm.Settings.cs`, `MainForm.Service.cs`, `Lang.cs` | Вынесен `LogFormatting` (`PATCH `, RU/EN теги, `Подключение:` → `DNS   `, строковый `NrptEffective` и `SystemResolver` в `SummarizeJsonForScreen`), переведены оставшиеся сырые вызовы на `LogEvent`, `SupportReport` читает `rawLogBuffer` и включает `SignaturePublisher`/`AdditionalCopies`. | `OfflineTests.Consolidation122.cs` (`8`) + `SELF_TEST` (`3827/3827`) + `ALL_CONTRACTS` |
| `AUD-A` | P0 | Глубокий аудит Engine/Ownership/Zapret WAL: слияние `STATE_VERSION_UNSUPPORTED` в `STATE_INVALID`, тихий сброс битого `conflict-backup.json`, пропуск DirectAccess/DNSSEC/IPsec в сигнатуре NRPT, риск удаления `Planned`-файлов при откате WAL Zapret, неполная проверка `TrustedInstaller`/generic-write ACL и цепочки предков Zapret, отсутствие `WaitForDrain` на границе `EngineChannel`. | `Engine.ps1`, `ConflictResolver.cs`, `ScriptStore.cs`, `EngineChannel.cs`, `Recovery.cs`, `AssistedNative.cs`, `Program.cs`, `Messages.cs`, `Lang.cs`, `OWNERSHIP.md` | Fail-closed `CONFLICT_BACKUP_INVALID` (129 кодов), сохранение `STATE_VERSION_UNSUPPORTED`, WAL `PreSnapshot`+`Writing` до записи, сохранение `Planned`-файлов при компенсации, строгий `AssertProtectedMachineAcl` (`TrustedInstaller` SID + `0x50000000` + `S-1-3-0`), `InspectVerifiedMachineZapret` по предкам/`bin`/`*-user.txt`, `WaitForDrain` + `ReceiptHold.Uncertain`, `Disable` проверяет очистку `ALT_HOSTS`/бэкапа. | `Engine.ConflictResolution.Tests.ps1` (#30, `79/79`) + `OfflineTests.Consolidation122.cs` (`RunDeepAudit122RegressionTests`) + Win11 `VS-21` |
| `AUD-B` | P0 | Глубокий аудит ALT HOSTS/Doctor/Benchmark/Switch: `Doctor.HttpStatusCodes` делил только по `;` (пропуская `,`), `Benchmark` принимал `HTTPS_TIMEOUT` за `L4:OK`, `Switch`/`ProviderPool` допускали выбор профилей с `AntiBot`/`RateLimited`, `Doctor` использовал устаревшие L4-данные и требовал `Servers.Length > 0` при `ALT_HOSTS_ACTIVE`. | `Health.cs`, `Doctor.cs`, `Probing.cs`, `Benchmark.cs`, `Switch.cs`, `MainForm.Main/Service/Health/Precision.cs` | Разделители `;` и `,` в `HttpStatusCodes`, строгий префикс `TLS_OK_HTTP_` для `L4:OK`, `429` в `RateLimited`, исключение `AntiBot`/`RateLimited`/`HttpWarning` из пула и зелёного статуса, `HostsEvidenceStamp` + `RouteContext` + `NetworkLifetime.OpenSession()` и честный `Unknown` при `NETWORK_ADMISSION_TIMEOUT`. | `OfflineTests.Consolidation122.cs` (`RunDeepAudit122RegressionTests`) + Win11 `VS-21`/`VS-23` |
| `AUD-C` | P0 | Глубокий аудит Patcher: админский fallback на `UserVaultRoot` для защищённых целей, пропуск UNC (`\\`/`//`) в 3 флагах `PatcherCli` и `ResolveUserTargetPath`, риск переполнения `AsarReader`, неполное сканирование дополнительных копий, потеря отката парных копий при `StaleAfterUpdate` основной, отсутствие `--en` в elevated args и риск очистки кэшей Electron под админом. | `PatcherJournal.cs`, `PatcherSpec.cs`, `PatcherScanner.cs`, `PatcherExecutor.cs`, `PatcherCli.cs` | Запрет fallback на `UserVaultRoot` для не-user-writable целей, отказ UNC/device на всех 6 путях CLI и `ResolveUserTargetPath`, overflow-safe `AsarReader`, полный `ScanTargetCore` для копий, `InvalidatedByPatch` только при валидной исходной подписи, фиксированный диск + `O="Google LLC"` в `TryReadSignedCliVersion`, откат восстановимых копий, `--en` в UAC, `exit 3` на `--patcher-test-root` в Release. | `OfflineTests.Consolidation122.cs` (`RunDeepAudit122RegressionTests`) + Release CLI `exit 3` + Win11 `VS-22` |
| `AUD-D` | P0 | Глубокий аудит Updater/IPC v2/Lifecycle: `ValidatePeX64` не проверял флаги COFF exe/не-DLL, не было `CertRevocation.Callback`/`UseCookies=false` и перепроверки SHA-256 внутри цикла замены, `SingleInstanceIpc` не проверял Medium IL (`>= 0x2000`), Release-отказ зависел от позиции флагов, `ConfigFile.Clone` терял поля кэша обновлений, `ResetToDefaults` сбрасывал активный `custom.*`. | `UpdateChecker.cs`, `Program.cs`, `StartupProtocol.cs`, `CrashGuard.cs`, `AppSettings.cs`, `ConfigFile.cs`, `MainForm.Lifetime/Settings/Info/Assisted.cs` | Строгий `^stage-[a-f0-9]{32}$` на CLI cleanup + проверенный корень обновлений, `COFF 0x0002 & !0x2000`, `CertRevocation.Callback`, hash-check внутри retry с откатом `RetryFileFunc`, Medium IL в `SingleInstanceIpc`, позиционно-независимый Release `exit 3`, сохранение всех полей `ConfigFile.Clone` и активного `custom.*`, блокировка закрытия/обновления при `elevatedBusy`/`HasUnresolvedPending()`. | `OfflineTests.Consolidation122.cs` (`RunDeepAudit122RegressionTests`) + 8× Release CLI `exit 3` + Win11 `VS-22` |
| `AUD-E/F` | P1 | Глубокий аудит Custom Profiles/PII/UI/Gates: пропуск `home.arpa`/запятых в `Servers`/коллизий шаблонов, карантин `FUTURE_VERSION`, отсутствие проверки всех хостов `L2` и bootstrap для 0-pin custom CLI, утечки JSON-секретов/cookie/JWT и имён Windows с пробелами в логах/отчёте, отсутствие `EMPTYDIR` и `--policy-contract-test`/`--all-contract-tests` (`exit 3`) в гейтах. | `CustomProfiles.cs`, `CustomProfilesForm.cs`, `Program.cs`, `SupportReport.cs`, `MainForm.Logs/Benchmark/Diagnostics.cs`, `ConflictResolveForm.cs`, `UiKit*.cs`, `Package.ps1`, `verify.ps1`, `test.ps1` | Полная валидация `CustomProfiles` (`MISSING_ID`/`DUPLICATE_ID`/`INVALID_SERVER_IP`/`home.arpa`/reparse до `CreateDirectory`), сохранение `FUTURE_VERSION`, унифицированный `ScrubSecretsOnly` + 2-проходная редакция spaced username + маскирование custom-имён, фиксы DPI/скроллбара/фокуса, `EMPTYDIR` и 6× Release `exit 3` в `verify.ps1`/`test.ps1`. | `OfflineTests.Consolidation122.cs` (`RunDeepAudit122RegressionTests`) + `STANDARD 29/29` + Win11 `RELEASE 29/29` + `UI_SCALE 10/10` |

---

## 5. DNS Provider Attestation (все 22 профиля каталога)

Снимок выполнен read-only `2026-12-07T13:20:32Z` (артефакт `.work/consolidation-122-baseline/dns-attestation-22.json`).  
**Исправление арифметики предыдущего отчёта:** в прошлом проходе фигурировало «9 из 11» при фактических 12 ответивших + 10 недоступных. В текущем независимом снимке: **11 живых + 11 недоступных = 22 профиля** (результат локально наблюдаем из одной сети; профили из каталога не удалялись, чтобы не ломать пользователей в других сетях).

| # | Профиль | Пул / Флаг | Статус снимка | `gemini.google.com` IP & L4 (HEAD/GET) | `www.google.com` маршрут |
|---|---|---|---|---|---|
| 1 | `ad.dagami.ru` | RES / STD | `FULL_CLEAN` | `179.254.186.80` (`H200/G200`) | `SAME_IP` (`179.254.186.80`, `H200/G200`) |
| 2 | `free.pereval.top` | PRI / STD | `CLEAN_SPLIT_WWW` | `144.31.159.214` (`H200/G200`) | `SPLIT` (`142.251.151.119`) |
| 3 | `dns.magicdns.ru` | RES / STD | `CLEAN_SPLIT_WWW` | `109.120.187.249` (`H200/G200`) | `SPLIT` (`142.251.154.119`) |
| 4 | `dns.malw.link` | PRI / STD | `ANTIBOT_OR_HTTP_ERR` | `48.102.233.174` (`H204/G302 /sorry`) | `SPLIT` (`142.251.155.119`) |
| 5 | `dns.zapret.moe` | PRI / EXP | `ANTIBOT_OR_HTTP_ERR` | `147.45.157.50` (`H204/G302 /sorry`) | `SPLIT` (`142.251.155.119`) |
| 6 | `d.webshiftvpn.ru` | RES / STD | `ANTIBOT_OR_HTTP_ERR` | `31.31.207.68` (`H204/G302 /sorry`) | `SAME_IP` (`31.31.207.68`, `H200/G200`) |
| 7 | `dns.bezmezhau.com` | PRI / STD | `PARTIAL_DOMAINS` | `143.20.64.55` (`TLS_ERR`; `cc` OK) | `SPLIT` (`142.251.157.119`) |
| 8 | `dns.dagami.ru` | PRI / STD | `PARTIAL_DOMAINS` | `179.254.186.80` (`H200/G200`; `gl/www TLS_ERR`) | `SAME_IP` (`179.254.186.80`) |
| 9 | `luma.dagami.ru` | PRI / STD | `PARTIAL_DOMAINS` | `91.218.247.249` (`H200/G200`; `gl TLS_ERR`) | `SPLIT` (`142.251.155.119`) |
| 10 | `cf.dns-ai.ru` | PRI / EXP | `PARTIAL_DOMAINS` | нет ответа (`cc` `31.31.207.68`, `gp TLS_ERR`) | нет ответа |
| 11 | `sync.bezmezhau.com` | RES / STD | `PARTIAL_DOMAINS` | `185.236.10.57` (`TLS_ERR` по 4 доменам) | `SPLIT` (`142.251.152.119`) |
| 12 | `dns.dns-ai.ru` | PRI / EXP | `UNREACHABLE` | таймаут (`45.15.184.29`, `46.29.165.153`) | — |
| 13 | `eu.geohide.ru` | PRI / EXP | `UNREACHABLE` | таймаут (`5.175.161.3`, `5.175.161.40`) | — |
| 14 | `doh.dagami.ru-2053` | PRI / EXP | `UNREACHABLE` | таймаут (`31.76.52.235`) | — |
| 15 | `dns.commonnet.work` | RES / EXP | `UNREACHABLE` | таймаут / EOF (`80.85.156.84`, `80.85.155.164`) | — |
| 16 | `doh.dagami.ru` | RES / EXP | `UNREACHABLE` | таймаут (`31.76.52.235`) | — |
| 17 | `geohide.ru` | RES / EXP | `UNREACHABLE` | таймаут (`5.175.161.3`, `5.175.161.40`) | — |
| 18 | `dns.geohide.ru` | RES / EXP | `UNREACHABLE` | таймаут (`31.25.239.132`, `45.13.237.213`) | — |
| 19 | `us.geohide.ru` | RES / EXP | `UNREACHABLE` | таймаут (`192.255.159.240`, `192.255.159.241`) | — |
| 20 | `dns.wlrus.cfd` | RES / EXP | `UNREACHABLE` | таймаут (`95.85.240.254`, `138.124.254.134`) | — |
| 21 | `dns.astracat.ru` | RES / EXP | `UNREACHABLE` | EOF (`135.106.217.200`) | — |
| 22 | `dns.astracat.network` | RES / EXP | `UNREACHABLE` | таймаут / EOF (`135.106.197.22`, `135.106.217.200`) | — |

**Вывод:** из-за высокой волатильности публичных бесплатных SmartDNS (11/22 недоступны, 3/11 живых под антиботом `/sorry`, лишь 1/22 полностью чист с `SAME_IP` в точке замера) интеграция пользовательских DoH-профилей (`F-029`) и L4-понижение антибот-профилей в `1.2.2` критически необходимы для практической устойчивости продукта.

---

## 6. Compatibility Matrix

| Компонент / ОС | Целевой режим | Статус проверки | Подробности и ограничения |
|---|---|---|---|
| **Windows 11 x64** | NRPT + системный DoH (основной), `ALT_HOSTS` (запасной) | **`NATIVE + RELEASE PASS` (final SHA)** | Полный гостевой `RELEASE` (27/27, 3 819 `SELF_TEST`) + нативная кампания `VS-21`/`VS-22`/`VS-23` с реальным UAC и `-Nat` пройдены на стенде `D:\AGDNS-TestStand` (build `26100.1742`) на точном EXE `F4717255...` с `NoSystemDrift=true` и `HOST_ISOLATION_VERIFIED`. |
| **Windows 10 x64 (1809+ / 17763+)** | NRPT Plain DNS + `ALT_HOSTS` fallback | `MOCK/OFFLINE PASS` / `DEFERRED BY OWNER` | `WindowsCapabilities` и Plain DNS/hosts-ветки покрыты офлайн-тестами; нативная Win10 VM не запускалась по явному запрету владельца в этом цикле. |
| **Antigravity (Electron)** | DNS-мост + Patcher | `OFFLINE/FIXTURE + LIVE SCAN PASS` | Обнаружение (`v2.38.0`), CAS-журнал, очистка кэшей и откат проверены на фикстурах и read-only скане. |
| **Antigravity IDE (2.5.5+ / 2.9+)** | DNS-мост + Patcher | `OFFLINE/FIXTURE + LIVE SCAN PASS` | Версия читается приоритетно из `product.json` (`ideVersion`, `v2.9.0`) / PE / реестра; связка с `CLI (agy)` сохранена. |
| **CLI (`agy`) `1.5.25`** | Обнаружение + Patcher | **`NATIVE READ-ONLY DRY-RUN PASS (4/4)`** | Локальный `%LOCALAPPDATA%\agy\bin\agy.exe` (`281 153 824 B`) определяется как `1.5.25` (`Authenticode Valid`), правило `agy-cli-eligibility-1525-x64` (`CanApply: true`, `DRY_RUN_READY`, **4/4** уникальных участка, `281153824 == 281153824`), поддержан смешанный twin-sync с `~/.gemini/bin/agy.exe` (`1.5.23`) и нативный UAC twin-copy apply/restore в `VS-22`. |
| **VPN / AmneziaVPN / Zapret (1 & 2) / Firewall** | Диагностика + разрешение конфликтов | **`OFFLINE + WIN11 NATIVE PASS`** | WAL Zapret, SCM/ACL-проверка защищённой установки (`Program Files` + отказ `ZAPRET_INSTALLATION_UNVERIFIED`), `ALT_HOSTS` + откат и сетевой переход QMP `link-down`/`link-up` подтверждены нативно на Win11 (`VS-21`/`VS-23`). |
| **Браузеры (Chrome/Edge/Brave/Opera/Firefox)** | Read-only диагностика Secure DNS | `OFFLINE/CONTRACT PASS` | Политики `BuiltInDnsClientEnabled` / `DnsOverHttpsMode` / `prefs.js` проверяются без мутации браузера. |

---

## 7. Полный QA Receipt (финальный срез после Deep Technical Hardening 1.2.2)

- **Источник прогона:** Win11 VM гостевой офлайн `RELEASE` (`%LOCALAPPDATA%\AGDNS\TestStand\evidence\guest-release-deep-audit-122\release-gate-result.json`, `guest-release-20261208T001002`) + хостовый `STANDARD` (`src/.work/logs/deep-audit-standard-10/test-summary.json`) + нативная кампания Win11 (`%LOCALAPPDATA%\AGDNS\TestStand\evidence\guest-native-deep-audit-122\native-campaign-summary.json`)
- **Timestamp (UTC):** `2026-12-08T00:27:08Z` (`RELEASE` PASS) / `2026-12-08T00:38:00Z` (Native `VS-21`–`VS-23` PASS) / `2026-12-08T00:38:27Z` (`HOST_ISOLATION_VERIFIED`)
- **`SourceManifestSHA256`:** `BBE17B2EBA5FF5B7AD09F037E326CC321EDB299C5E97450B5D72F23A7329B70D` (`279` файлов, `SourceStable = true`, `ArtifactsStable = true`, `FreshBuild = true`)
- **`ReleaseExeBytes` / `SHA256`:** **`19 752 559 B`** (`18.838 MiB`, запас до бюджета `19 800 000 B` = `47 441 B`) / **`9D2EBC4EB78B460689D46DD3C1487C9C8578D34002EFCFB60AC6BA2D0B94E913`** (**4× побайтово идентичен**: Host `STANDARD`, RC `build1`, RC `build2` из `src.zip`, Win11 VM `RELEASE`)

| Набор / Проверка | Уровень | Тип доказательства | Результат |
|---|---|---|---|
| Win11 VM `src/tools/test.ps1 -Mode RELEASE` (`Isolated`) | L1–L4 | `OFFLINE` / `CLEAN VM` | **29/29 PASS** (`1 024 004 мс`, `gateStatus=PASS`, 6× Release `exit 3`) |
| Host `src/tools/test.ps1 -Mode STANDARD` (`deep-audit-standard-10`) | L1–L4 | `OFFLINE` | **29/29 PASS** (`729 829 мс`, вкл. `EMPTYDIR` и `SELF_TEST >= 3800`) |
| `SELF_TEST` (`OfflineTests*.cs` + `Consolidation122` + `DeepAudit122`) | L2 | `OFFLINE` / `MOCK` | **3 874/3 874** (Host) / **3 882/3 882** (Win11 VM `RELEASE`) |
| `ENGINE_PS` (11 PowerShell-сьютов + `TRIPWIRE_SELFCHECK`) | L4 | `MOCK` / `FIXTURE` | **770/770 PASS** (0 gaps, 0 fail; вкл. `JC-1` 110/110 и `ConflictResolution` 79/79) |
| `E2E_OFFLINE` (Tiers 1–15) | L4 | `OFFLINE` / `INTEGRATION` | **437/437 PASS** (0 fail) |
| `ALL_CONTRACTS_BOUNDARY` + `EMPTYDIR` + `REGISTRY_STAND_HELPER` + 8× `exit 3` | L3 | `FIXTURE` / `INTEGRATION` | **PASS** (все 8 тестовых/брокерских/политических CLI-флагов возвращают `exit 3` в Release) |
| `OWNERSHIP_DOC` + `SOURCE_MANIFEST` + `FREEZE_CLEANUP` | L1 | `OFFLINE` | **PASS** (`129` кодов `Messages.cs` 1:1 с `src/OWNERSHIP.md`) |
| `UI_SMOKE` / `UI_SMOKE_STATES` / `UI_SURFACES` / `UI_SCALE` (96–192 DPI × RU/EN) | L4 | `OFFLINE` (Host + Win11 VM) | **13/13 PASS** (все 10 `UI_SCALE` 96–192 DPI RU/EN PASS) |
| `--ui-stress` (DPI + language + resize + 15-form resource soak) | L4 | `OFFLINE` (Host + Win11 VM) | **PASS** (`exit=0`, Win11 VM: `handles=0.00`, `gdi=-0.14`, `user=0.00`, `UI_RESOURCE_SOAK_PASS`) |
| Read-only `--patcher-scan` (финальный EXE `9D2EBC4E...`) | L4 | `NATIVE` (read-only CLI) | **PASS** (`exit=0`) |

---

## 8. Native Validation Report (честное разделение статусов)

| Сценарий | Класс | Статус | Детали / причина |
|---|---|---|---|
| Read-only `--patcher-scan` (`9D2EBC4E...`), `--patcher-dry-run cli` (`agy 1.5.25`), 22-profile live DNS attestation | `NATIVE` (read-only) | **PASS** | Хост-сеть, hosts, NRPT, DoH и приложения не изменялись. |
| `VS-21` (Win11 UAC Cancel `1223`, Trust refusal `Quiescent=true`, Enable `free.pereval.top` → Verify `162.35.51.217` → Switch `dns.bezmezhau.com` → Restore parity, `ALT_HOSTS` + Rollback, protected `Program Files` Zapret Apply/Rollback + `ZAPRET_INSTALLATION_UNVERIFIED` на `S-1-5-32-545`) | `NATIVE` (L5) | **PASS (7/7)** | Выполнено на `D:\AGDNS-TestStand` (build `26100`, реальный UAC Secure Desktop, `-Nat`) на точном EXE **`9D2EBC4E...`** (`guest-native-deep-audit-122`). |
| `VS-22` (Win11 portable single-instance IPC v2, другой SID `exit=3`, `ElevatedStartup` + stale copy под `LabAdmin`, twin-copy UAC-патч/откат `agy.exe` с защищённым `Program Files`) | `NATIVE` (L5) | **PASS (4/4)** | Все 4 подтеста прошли 100% на точном EXE **`9D2EBC4E...`** (`guest-native-deep-audit-122`). |
| `VS-23` (активный мост `free.pereval.top` → QMP `link-down` → `DoctorDownExit=1` → `link-up` → `DoctorUpExit=0` + повторный резолв `162.35.51.217` → `--restore` до точного baseline) | `NATIVE` (L5) | **PASS (1/1)** | Переход интерфейса и восстановление резолва подтверждены на точном EXE **`9D2EBC4E...`** (`LocalNrpt=0`, `DoH=12`, `NoSystemDrift=true`). |
| Безопасность стенда и изоляция хоста | `NATIVE` (L5) | **PASS** | `GUEST_SHUTDOWN_COMPLETE`, `OFFLINE_IMAGE_CHECK_PASSED` (`0 errors`), **`HOST_ISOLATION_VERIFIED`** (`AllUnchanged=true`, 11/11 срезов, `host-after-deep-audit-122.json`). |
| Win10 x64 (1809+) native smoke | `NATIVE` (L6) | **NOT VERIFIED (DEFERRED BY OWNER)** | Нативный запуск Win10 VM не выполнялся по решению владельца; ветки Plain DNS / `ALT_HOSTS` покрыты офлайн-тестами (`MOCK`/`FIXTURE`). |

---

## 9. Release Candidate Manifest (`1.2.2`)

### Финальный технически укреплённый RC (`rc-202612080301`, после Deep Technical Hardening 8 декабря 2026 года)

Каталог артефактов: `.work/rc-1.2.2/rc-202612080301/release-final/`

| Артефакт | Размер | SHA-256 | Примечание |
|---|---|---|---|
| `build1/AntigravityGeminiDns.exe` (рабочее дерево) | `19 752 559 B` (`18.838 MiB`, запас `47 441 B`) | `9D2EBC4EB78B460689D46DD3C1487C9C8578D34002EFCFB60AC6BA2D0B94E913` | Сборка #1 (`src/app/Build.ps1`), идентична сборке `STANDARD` |
| `build2/AntigravityGeminiDns.exe` (из `src.zip`) | `19 752 559 B` (`18.838 MiB`) | `9D2EBC4EB78B460689D46DD3C1487C9C8578D34002EFCFB60AC6BA2D0B94E913` | **100% побайтовое совпадение 4×** (`STANDARD`, `build1`, `build2`, Win11 VM `RELEASE`) |
| `release-final/AntigravityGeminiDns-1.2.2-win-x64.zip` | `14 359 042 B` (`13.694 MiB`) | `1C125254DDF341399F3991D7B3F16AD6A6C4B792FB0B6280150CEB54A165F3C8` | 7 файлов: EXE, `LICENSE`, 4 `docs/licenses/*`, `README.md` |
| `release-final/AntigravityGeminiDns-1.2.2-src.zip` | `1 536 684 B` (`1.465 MiB`) | `4EF0207CCABA944F07E76300403253EB2B5EC1DC46FE06CCED7C274B3B7C87C8` | 301 файл (с обновлённым `CHANGELOG.md`), 0 запрещённых/бинарных файлов |
| `release-final/SHA256SUMS.txt` | 2 строки | — | Канонические суммы обоих ZIP (`Package.ps1`, receipt `package-receipt-7cdcd18c00b9419bb7def526d91513c9.json`) |
| `release-final/source-manifest-rc.json` | 279 файлов | `BBE17B2EBA5FF5B7AD09F037E326CC321EDB299C5E97450B5D72F23A7329B70D` | Идентичен `SourceManifestSHA256` прогонов `STANDARD` и Win11 VM `RELEASE` |

### Предыдущий срез RC после приёмки владельца (`BUG-11`–`BUG-13`)

Каталог артефактов: `.work/rc-1.2.2/rc-20261207204527/`

| Артефакт | Размер | SHA-256 | Примечание |
|---|---|---|---|
| `build1/AntigravityGeminiDns.exe` (рабочее дерево) | `19 706 880 B` (`18.794 MiB`, запас `93 120 B`) | `0299F3E5DD920D49B5C86A635E9E675A22EE9BCAF527EEE149B31180A06EBBED` | Сборка #1 (`src/app/Build.ps1`), идентична сборке `STANDARD` |
| `build2/AntigravityGeminiDns.exe` (из `src.zip`) | `19 706 880 B` (`18.794 MiB`) | `0299F3E5DD920D49B5C86A635E9E675A22EE9BCAF527EEE149B31180A06EBBED` | **100% побайтовое совпадение** 3× (`STANDARD`, `build1`, `build2`) |
| `release/AntigravityGeminiDns-1.2.2-win-x64.zip` | `14 316 976 B` (`13.654 MiB`) | `AB76E9C8561D1AACBA2CB77147C477405CB09EF6DAF40EC99426B777950E9EEB` | 7 файлов: EXE, `LICENSE`, 4 `docs/licenses/*`, `README.md` |
| `release/AntigravityGeminiDns-1.2.2-src.zip` | `1 515 021 B` (`1.445 MiB`) | `AC0D1ACADAF3FAE63E1AB995054272EB8810E67E826A4D4AF0360887302B7E0E` | 301 файл, 0 запрещённых/бинарных файлов |
| `release/SHA256SUMS.txt` | 2 строки | — | Канонические суммы обоих ZIP (`Package.ps1`) |
| `source-manifest-rc.json` | 279 файлов | `87ED0875BCEB5BF2D6282C9BBDA05FAD75EF084CE00F84ED1F1C818DE89BF76F` | Идентичен `SourceManifestSHA256` прогона `STANDARD` (`28/28 PASS`) |

- **Верификация финального SHA `0299F3E5...`:** `src/tools/test.ps1 -Mode STANDARD` **28/28 PASS** (`standard-20261207202407-c2b276`: `SELF_TEST 3 827/3 827`, `ENGINE_PS 761/761`, `E2E_OFFLINE 437/437`, `ALL_CONTRACTS`, `UI_SCALE` 96–192 DPI RU/EN 10/10, `OWNERSHIP_DOC`), `--ui-stress` **PASS** (`UI_RESOURCE_SOAK_PASS`, нулевые утечки `handles=-2.29`, `gdi=-0.54`, `user=-0.37`), `EMPTYDIR --version = 1.2.2` **PASS**, живой read-only `--patcher-scan` **PASS** (`InvalidatedByPatch` + `Google LLC` и точное обнаружение непропатченной `~/.gemini/bin/agy.exe [IDE]`, `CanSyncCopies: true`).
- **Примечание по нативной кампании Win11 (`VS-21`–`VS-23`):** прогон на стенде `D:\AGDNS-TestStand` был выполнен и подтверждён `PASS` на предыдущем RC SHA `F4717255...` (`rc-20261207173601`). Между `F4717255...` и `0299F3E5...` контуры DNS/NRPT/DoH/`hosts`/Firewall/Zapret/IPC/Startup (`Engine.ps1`, `ConflictResolver.cs`, `ElevatedStartup.cs`, `PendingElevation.cs`) не менялись — изменения затронули только патчер, логи и локализацию (покрыты новыми регрессионными тестами в `SELF_TEST` включая UAC `AdmittedReceipt` + sibling sync). При запросе владельца возможен повторный прогон `VS-22` на стенде Win11 на финальном SHA.

### Предыдущий срез RC (`rc-20261207173601`, база нативной кампании Win11)

Каталог артефактов: `.work/rc-1.2.2/rc-20261207173601/` (рабочая копия EXE также обновлена в `src/.work/build/AntigravityGeminiDns.exe`)

| Артефакт | Размер | SHA-256 | Примечание |
|---|---|---|---|
| `build1/AntigravityGeminiDns.exe` (рабочее дерево) | `19 667 890 B` (`18.757 MiB`) | `F4717255F9CD8F2940A21FEC9864A7487B9C5F339B3307D215C0A18BD76F638D` | Сборка #1 (`src/app/Build.ps1`) |
| `build2/AntigravityGeminiDns.exe` (из `src.zip`) | `19 667 890 B` (`18.757 MiB`) | `F4717255F9CD8F2940A21FEC9864A7487B9C5F339B3307D215C0A18BD76F638D` | **100% побайтовое совпадение** с #1 и чистой сборкой #3 внутри Win11 VM (`RELEASE`) |
| `release/AntigravityGeminiDns-1.2.2-win-x64.zip` | `14 275 883 B` (`13.615 MiB`) | `D1E06187D4118B52B55C6FE67B476B5533DC4885B40D30A9BC99D8570853ADE9` | 7 файлов: EXE, `LICENSE`, 4 `docs/licenses/*`, `README.md` |
| `release/AntigravityGeminiDns-1.2.2-src.zip` | `1 507 137 B` (`1.437 MiB`) | `2D2A1058C4B349B4F3CED9232B61756884F8621A74E6ED16B565045D9D3490E6` | 301 файл, 0 запрещённых/бинарных файлов |
| `release/SHA256SUMS.txt` | 2 строки | — | Канонические суммы обоих ZIP (`Package.ps1`) |
| `source-manifest-rc.json` | 279 файлов | `7895AB4167212B3ED54B4D93C00C8DA20255355A0AF24B4DEC8BD4E1C9B5E128` | Идентичен `SourceManifestSHA256` прогона Win11 VM `RELEASE` |
| `.work/git-rc-1.2.2/` (ветка `release/1.2.2-candidate`) | база `95dbdc2a` | — | Изолированный клон поверх публичной `main`, `FORBIDDEN_COUNT=0`, не коммитился и не пушился |

---

## 10. Release Notes (`1.2.2`)

**Antigravity-Gemini DNS 1.2.2** — финальный консолидированный стабилизационный релиз ветки `1.2.x` (объединяет 1.2.2 и ранее планировавшуюся 1.2.3) с сохранением интерфейса (`Segoe UI`, 5 вкладок, трей, совместимость `JC-1`).

- **Пользовательские DNS/DoH-профили:** добавление, редактирование, проверка (L1–L4), импорт/экспорт и сброс собственных HTTPS DoH-профилей через «Настройки» → «Свои DNS-профили…» и CLI `--custom-profile-*` (`custom-profiles.json`, до 32 профилей, автоматическая миграция настроек v1.0–v1.1).
- **Полная поддержка `CLI (agy)` `1.5.25+` и очистка UI логов:** встроенное clean-room правило `agy-cli-eligibility-1525-x64` (4/4 участка, смешанный twin-sync, подписанный fallback версии); лаконичные человекочитаемые логи и «Технические подробности» в UI при сохранении 100% сырых технических данных в буфере экспорта по кнопке «Копировать»; исправлен расчёт высоты строк `DarkVScrollBar` на 192 DPI.
- **Многослойная диагностика L1–L5 и честное распознавание антибота Google:** разделены DoH/DNS (L1), системная политика (L2), TLS SNI (L3) и HTTP-ответы (L4: `200`/`204`/`302 → /sorry`/`429`); профили под антиботом или лимитом `429` получают явный статус и не выбираются как «Лучший»; `ALT_HOSTS_ACTIVE` проверяется через hosts-aware системный резолвер.
- **Усиление надёжности и безопасности:** WAL-транзакции и elevated-ветка Zapret с проверкой SCM/ACL; сохранение посторонних строк в `hosts` при `Invoke-Restore`; потоковое хеширование в патчере (`-41.9%` пиковой памяти при сканировании `agy.exe`); проверка свободного места (`INSUFFICIENT_DISK_SPACE`) и точные причины блокировки записи в самообновлении; user-scoped IPC v2 с DACL/MIC; полный паритет RU/EN и CLI-справки (`--help --en`).
- **Поставка и воспроизводимость:** 3× побайтово воспроизводимый portable EXE (`18.76 MiB`, проверено включая чистую Win11 VM), portable ZIP с `LICENSE` и 4 уведомлениями .NET Windows Desktop, чистый source ZIP и 2-строчный `SHA256SUMS.txt`.

---

## 11. Known Limitations

1. **Внешние бесплатные SmartDNS-провайдеры:** доступность сторонних серверов и триггеры Google `/sorry` (при раздельной маршрутизации `gemini.google.com` и `www.google.com` или общих IP-адресах) находятся вне контроля AGDNS. Приложение честно выявляет проблему на уровне L4 и позволяет пользователю подключить собственный DoH-профиль.
2. **Windows 10 (1809+):** нативная проверка на отдельной Win10 VM отложена по решению владельца (покрыто офлайн-тестами `MOCK`/`FIXTURE`).
3. **Модель доверия обновлений:** встроенный updater проверяет HTTPS allowlist GitHub Releases, SHA-256 (`SHA256SUMS.txt` / API `digest`), PE32+ x64 и `--version`, но без независимой Authenticode-подписи сертификатом разработчика; при отсутствии доверия к GitHub Releases пользователь должен сверять `SHA256SUMS.txt` вручную.
4. **Охват 1.3.0:** визуальный редизайн (`OVR-01`–`OVR-07`), удалённый подписанный каталог и удаление legacy-символов (`F-025`, `F-030`) сознательно исключены из `1.2.2`.

---

## 12. Финальный вердикт

**`TECHNICALLY HARDENED CANDIDATE — READY FOR SEPARATE UI/UX POLISH PASS (NOT FINAL PUBLISH GO)`**

Все инженерные, архитектурные, функциональные, офлайн-QA (`STANDARD 29/29`), чистый Win11 VM `RELEASE` (`29/29 PASS`, `SELF_TEST 3 882` в VM / `3 874` на хосте, `ENGINE_PS 770`, `E2E 437`, `UI/DPI 13/13`, `UI_STRESS PASS`), полная нативная кампания Win11 (`VS-21` 7/7, `VS-22` 4/4, `VS-23` 1/1 + `NoSystemDrift=true` + `HOST_ISOLATION_VERIFIED`), бюджет веса (`19 752 559 B ≤ 19 800 000 B`) и **4× побайтовая воспроизводимость (`9D2EBC4E...`)** полностью подтверждены квитанциями.  
**Статус публикации:** это технически укреплённый кандидат, готовый к следующему отдельному проходу UI/UX polish, но **не финальный GO на публикацию**; нативная проверка Windows 10 остаётся `NOT VERIFIED` (отложена владельцем), а `IMP-01`/`RB-09` (Git commit/tag/push/GitHub Release) удерживаются до явной команды владельца.

---

## 13. Точка продолжения работы (Owner-Gated Actions)

1. **Отдельный проход UI/UX polish** поверх технически укреплённого кандидата `9D2EBC4E...` (с сохранением Visual Design Freeze и повторной проверкой `UI_SCALE`/`STANDARD`).
2. **Git-перенос и публикация (`IMP-01`, `RB-09`):** только после UI/UX polish и по явной команде владельца — commit + push в `main`, тег `v1.2.2` и публикация GitHub Release с `AntigravityGeminiDns-1.2.2-win-x64.zip`, `AntigravityGeminiDns-1.2.2-src.zip` и `SHA256SUMS.txt`.
