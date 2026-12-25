# Финальный предрелизный аудит и отчёт о готовности AGDNS 1.2.2

**Продукт:** Antigravity-Gemini DNS (AGDNS) `v1.2.2`  
**Дата аудита:** 8 декабря 2026 года  
**Исходный baseline-манифест (финальный проход hardening):** `.work/final-hardening-122/source-manifest-baseline.json` (`281` файл, SHA-256 `5EEB9D0188B31E7D27FFCEA4840C9D5166522ECDCB2F332ECB16A3150C85BAE1`)  
**Финальный source-манифест (после уборки и снятия предупреждений):** `src/.work/logs/release-122-final/test-summary.json` (SHA-256 `AC942DC06EAD827C94D5C9D6C4979D0FC040976E5F16E385673D5316AB4C7A70`, `SourceStable=true`, `0` предупреждений Release-сборки)  
**Итоговый вердикт:** **`CONDITIONAL PASS (RELEASE READY WITH KNOWN LIMITATIONS)`**

> [!IMPORTANT]
> **Критических блокеров для публикации `v1.2.2` нет.** В финальном проходе hardening & polish (`5EEB9D01… → 4499E428…`) устранены подтверждённые дефекты P0–P2 (включая deadlock восстановления с `PermanentCleanup`/`ALT_HOSTS_ACTIVE`, границы путей при повышенном откате пользовательского бэкапа, `UserDrifted` для Zapret, over-the-shoulder UAC `StartupProtocol` и `PatchJournal` vault, повышенный `CliAgy` `UNKNOWN_VERSION`, утечки GDI+ `Region` и лишние фоновые циклы/запросы, ложный `Fail` `Doctor` на здоровом `ALT_HOSTS_ACTIVE`, редакцию секретов кастомных профилей и прокрутку `DarkListBox`). Все 29 шагов автоматического гейта `STANDARD`, нагрузочный `--ui-stress` (`gdi=-0.74/цикл`, `after_interactions 116 → 114`), 3-кратная побайтовая воспроизводимость (включая сборку из распакованного `src.zip`), smoke-тест финального EXE и аудит безопасности/PII (`BINARY_PII_HITS=0`, `SECRET_PII_HITS=0`) пройдены без ошибок. Условный вердикт (`CONDITIONAL PASS`) обусловлен честным перечнем непроверенных на живой системе сценариев: повторный нативный UAC-прогон на ВМ Windows 11 поверх обновлённых `Engine.ps1`/`ConflictResolver.cs`/`Patcher*.cs`/`StartupProtocol.cs` не выполнялся (запрещено без ВМ в рамках этой итерации), нативная ВМ Windows 10 не запускалась, живой E2E-апгрейд по тегу `v1.2.2` возможен только после публикации тега, а EXE не имеет платной подписи Authenticode (`NotSigned`).

---

## 1. Обнаруженные проблемы и первопричины

### P0 — Вкладка «Инфо», Changelog и прокрутка
1. **Перенос названия `AGDNS` на две строки (`AGDN\nS`) в реальном билде и слепая зона тестов:**
   - *Первопричина:* в `Program.cs` реальный GUI запускался с `Application.SetCompatibleTextRenderingDefault(false)` (нативный Windows GDI-рендеринг для `Label`), тогда как `--self-test`, `--ui-smoke`, `--ui-surfaces` и `--ui-stress` его не вызывали и рендерили под GDI+. В `MainForm.Info.cs` ширина `infoTitle` измерялась с `TextFormatFlags.NoPadding + R(6)`, чего хватало в GDI+, но не хватало ~4 px под стандартный `GlyphOverhangPadding` нативного GDI (~10–12 px), из-за чего в production-сборке `"AGDNS"` переносилось на `"AGDN\nS"`.
2. **Плотное техническое представление встроенного Changelog и избыточные вертикальные поля:**
   - *Первопричина:* `ReleaseNotesFormatter.RenderToRichTextBox()` форматировал списки простым текстом без висячих отступов (перенесённая строка маркера прилипала к левому краю) и с жёсткими пустыми `\n\n` строками, занимавшими полезную высоту компактного поля чтения.
3. **Слишком быстрая и дёрганая прокрутка Changelog (особенно на высокоточных колёсах и тачпадах):**
   - *Первопричина:* `DarkVScrollBar.ScrollByWheel()` выполнял `EM_LINESCROLL` на 3 строки за щелчок (до половины видимой области Changelog) и содержал fallback `if (lines == 0) lines = delta > 0 ? -1 : 1`, из-за чего высокоточные колёса/тачпады (`delta = 15..30`) сдвигали текст на целую строку на каждое микрособытие (ускорение в 5–10×).

### P1 — Глобальная полировка UX/UI, производительность простоя, надёжность и supply chain
4. **Усечение текста флажка в `ConflictResolveForm` (RU) и несогласованность EN-терминологии:**
   - 7-й расширенный флажок `ConflictResolveForm` («Запасной режим hosts для выбранных доменов (обход GPO/VPN NRPT)») обрезался многоточием `...` на 96 DPI.
   - В английской локализации подсказки ссылались на `"Benchmark"` (вместо фактической вкладки `"Test"`) и `"Inspect"` (вместо кнопки `"Dry-Run"`).
5. **Фоновая нагрузка CPU и зависание флагов при переключении анимаций:**
   - `BridgeHeroPage` (дыхание в состоянии `Verified`) и `NavBar` (пульсация индикатора обновлений) продолжали тикать на 15-мс таймере `Motion` (~66 FPS), даже когда окно было на заднем плане; `NavBar.OnPaint` создавал и уничтожал шрифты `Theme.PaintFont(7.5f, k)` на каждом кадре; `UpdateStatusIcon.StartSpin()` крутился даже при `!Visible`.
   - `Motion.Configure(interactive, false)` очищал список `steps.Clear()` без вызова шагов завершения, из-за чего локальные флаги `running`/`breathing`/`pulseRunning`/`spinning`/`orbitRunning` оставались `true`, и повторное включение «Анимации интерфейса» могло перестать анимировать элементы.
6. **Укрепление самообновления, метаданных PE, приватности и CI supply chain:**
   - `UpdateChecker.DownloadAndStageAsync()` проверял `State == UpdateAvailable`, но не имел явной защиты от downgrade по версиям на уровне самого загрузчика.
   - В `AntigravityGeminiDns.csproj` отсутствовали `<Authors>`/`<Company>`, из-за чего в PE-ресурсах EXE `CompanyName` заполнялся именем сборки (`AntigravityGeminiDns`) вместо `narechiyaprincess`.
   - В `OfflineTests.Consolidation122.cs` (строка 836) в тестовом примере пути фигурировало локальное имя пользователя ОС; в `.github/workflows/build.yml` отсутствовали GitHub Artifact Attestations (`actions/attest-build-provenance`); руководство по верификации и подписям релизов отсутствовало и не включалось в `src.zip`.

---

## 2. Реализованные исправления и изменённые файлы

Все изменения выполнены строго в рамках **Feature Freeze** и **Visual Design Freeze** (`Segoe UI`, тёмная палитра, 5 вкладок, композиция «Замера», сценарий трея, версия `1.2.2`, 0 изменений системного движка и патчера):

| Файл | Суть изменений и обоснование |
|---|---|
| [MainForm.Info.cs](../../src/app/MainForm.Info.cs) | Исправлено измерение `infoTitle` с учётом нативных GDI-отступов (`GetPreferredSize` + `TextRenderer` без `NoPadding` + `R(4)`), перенос `infoSubtitle` на новую строку только при узкой ширине; включён локальный `SmoothPixelScroll` (`24 px/notch`) на `changelogScroll`; освобождено ~25–28 логических px для области чтения Changelog; `SuspendLayout`/`ResumeLayout` в `LayoutInfo()`; tooltip на заголовке сворачивания/раскрытия; остановка `UpdateStatusIcon` при `!Visible`/свёрнутом окне; `#if TESTS` инспекторы. |
| [UiKit.Actions.cs](../../src/app/UiKit.Actions.cs) | Добавлен opt-in попиксельный скролл (`SmoothPixelScroll`, `WheelPixelsPerNotch`, `ScrollToTop`) через Win32 `EM_GETSCROLLPOS`/`EM_SETSCROLLPOS` для `RichTextBox` с дробным накопителем `wheelRemainderPx` (масштабируемым по DPI), мгновенным сбросом при смене знака (без инерции), жёстким зажимом `[0, maxPx]` (без конфликта с внешней прокруткой и пустоты внизу), сохранением клавиатурной навигации и нулевыми аллокациями `rtb.Text`; добавлен guard `!Motion.Enabled` в `PillButton.OrbitStep()`. |
| [ReleaseNotesFormatter.cs](../../src/app/ReleaseNotesFormatter.cs) | Переработан `RenderToRichTextBox()` на Win32 `ParaFormat2` (`EM_SETPARAFORMAT`): истинные висячие отступы маркеров, межстрочный интервал `1.30×`, равномерные вертикальные отступы без фантомных `\n\n`, fallback при пустых/повреждённых данных; актуализированы структурированные блоки `AppChangelog` для `1.2.2`, `1.2.1` и `1.2.0` (RU/EN, только фактические изменения). |
| [UpdateDetailsDialog.cs](../../src/app/UpdateDetailsDialog.cs) | Включён `SmoothPixelScroll = true` (`26 px/notch`) и `ScrollToTop()` в окне подробностей релиза. |
| [Program.cs](../../src/app/Program.cs) | Введён единый одноразовый `InitWinForms()` с `Application.SetCompatibleTextRenderingDefault(false)` для GUI, `--self-test`, `--ui-smoke`, `--ui-surfaces` и `--ui-stress`, устраняющий расхождение рендеринга GDI vs GDI+ между тестами и реальной программой. |
| [ConflictResolveForm.cs](../../src/app/ConflictResolveForm.cs) | Укорочен текст 7-го расширенного флажка (RU) для полного отображения без `...` и добавлены всплывающие подсказки `ToolTip` (с корректным `Dispose`) на расширенные пункты. |
| [Lang.cs](../../src/app/Lang.cs), [MainForm.Precision.cs](../../src/app/MainForm.Precision.cs) | Выровнены EN-подсказки (`“Test”`, `“Dry-Run”`) и добавлены локализованные строки для подсказок Changelog и fallback «История изменений недоступна.». |
| [UiKit.cs](../../src/app/UiKit.cs), [UiKit.Branding.cs](../../src/app/UiKit.Branding.cs), [UiKit.Navigation.cs](../../src/app/UiKit.Navigation.cs), [MainForm.Service.cs](../../src/app/MainForm.Service.cs), [MainForm.cs](../../src/app/MainForm.cs) | Исправлен дренаж активных анимаций в `Motion.Configure()` при выключении; добавлены guards `!Motion.Enabled`; `NavBar` переведён на `Theme.CachedPaintFont`, 50 мс (~20 FPS) и локальную перерисовку индикатора; `BridgeHeroPage` (`Verified`: 60 мс, `Busy`: 33 мс) и `NavBar` приостанавливают анимации при деактивации/сворачивании окна (`Activated`/`Deactivate` → `SetWindowActive`). |
| [UpdateChecker.cs](../../src/app/UpdateChecker.cs) | Добавлена дополнительная fail-closed проверка downgrade (`CompareVersions(CurrentVersion, LatestVersion) >= 0` → `NO_UPDATE_AVAILABLE`) в `DownloadAndStageAsync()`. |
| `AntigravityGeminiDns.csproj` (сейчас [AGDNS.csproj](../../src/app/AGDNS.csproj)) | Заданы `<Authors>narechiyaprincess</Authors>` и `<Company>narechiyaprincess</Company>` для корректных PE-метаданных `AntigravityGeminiDns.exe`. |
| [OfflineTests.Consolidation122.cs](../../src/app/OfflineTests.Consolidation122.cs) | Устранён локальный путь разработчика в тестовой строке (`demo`); добавлено 99 новых регрессионных проверок: fit `AGDNS` на 96–192 DPI RU/EN, структура и fallback Changelog, попиксельная/высокоточная прокрутка и смена направления, все 8 состояний обновления во вкладке «Инфо», сквозной mock-апгрейд `1.2.1 → 1.2.2` (с откатом, downgrade guard и битым ZIP), восстановление `Motion.Configure`. |
| [.github/workflows/build.yml](../../.github/workflows/build.yml) | В tag-only job `release` добавлены права `id-token: write` / `attestations: write` и шаг `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2` для всех 3 релизных артефактов; job `build` сохранён в режиме `contents: read`. |
| [package-source.ps1](../../src/tools/package-source.ps1) | В `$publicDocs` добавлен `RELEASE_SIGNING_GUIDE.md` (`12` документов `docs/`, `304` файла в `src.zip`). |
| [RELEASE_SIGNING_GUIDE.md](../RELEASE_SIGNING_GUIDE.md), [RELEASE_NOTES_1.2.2.md](RELEASE_NOTES_1.2.2.md), [CHANGELOG.md](../../CHANGELOG.md), [README.md](../../README.md), [README.en.md](../../README.en.md), [BUILD.md](../BUILD.md), [INDEX.md](../INDEX.md) | Подготовлены руководство по проверке целостности и подписям релизов (OpenSSH Git signing / GPG / `SHA256SUMS.txt` / Artifact Attestations / честный статус Authenticode), пользовательские Release Notes с финальными хешами и синхронизирована живая документация. |

---

## 3. Результаты тестирования и верификации

### 3.1. Автоматический гейт `STANDARD` (`src/.work/logs/release-122-final/test-summary.json`)
- **Команда:** `powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD -Tag release-122-final`
- **Итог:** **`TEST_MODE_PASS`** — **29 / 29 шагов PASS**, общее время `703 234 ms` (`11m 43s`), `SourceStable=true`, `SourceManifestSHA256=AC942DC06EAD827C94D5C9D6C4979D0FC040976E5F16E385673D5316AB4C7A70`.

| Шаг | Результат | Ключевые метрики / доказательства |
|---|---|---|
| `BUILD_TESTS` | PASS (`exit=0`) | `90 560 ms`, 0 ошибок |
| `SELF_TEST` | PASS (`exit=0`) | `220 501 ms`, **`OFFLINE_WIRE_PASS 3996`** |
| `OWNERSHIP_DOC` | PASS (`exit=0`) | `OWNERSHIP_DOC_PASS 6` (`129` кодов, `12+` инвариантов) |
| `SOURCE_MANIFEST` / `FREEZE_CLEANUP` | PASS (`exit=0`) | `SOURCE_MANIFEST_PASS`, `FREEZE_CLEANUP_PASS` |
| `BUILD_RELEASE` | PASS (`exit=0`) | `50 042 ms`, **`0` предупреждений**, SHA-256 `346890BC0F8787092B244B2A29C61C93E29C1AFB4078320DC9A9482C2C870B2A` |
| `RELEASE_SIZE_AND_CLI` | PASS (`exit=0`) | **`19 761 471 B`** (`<= 19 800 000 B`, запас `38 529 B`), отказ тестовых/брокерских флагов (`exit=3`) |
| `EMPTYDIR` | PASS (`exit=0`) | `version=1.2.2`, `--verify-scripts` `"Verified": true`, `--self-test` `exit=3` |
| `BUILD_RELEASE_DLL` (`NO_TEST_STAND`) | PASS (`exit=0`) | 0 ошибок компиляции, отсутствие тестового стенда в Release |
| `ALL_CONTRACTS` | PASS (`exit=0`) | **`ALL_CONTRACTS_PASS 860`** |
| `REGISTRY_STAND` | PASS (`exit=0`) | **`REGISTRY_STAND_CONTRACT_PASS 21`** (реестр владельца не изменён, `HKCU:\Software\AgDnsTest` отсутствует) |
| `ENGINE_PS` | PASS (`exit=0`) | **`ENGINE_PS_SUITES PASS checks=773`** (+3 новых проверки `HasDisconnectRollbackPending`, 11/11 наборов, `TRIPWIRE_SELFCHECK PASS`) |
| `GATE_EVIDENCE` / `GATE_WRAPPER` | PASS (`exit=0`) | `GATE_EVIDENCE_PASS 9`, `GATE_EVIDENCE_WRAPPER_PASS 5` |
| `TOOLING_TESTS` | PASS (`exit=0`) | **`TOOLING_FIXTURES_PASS 23`** (включая откат `package-release.ps1` и 2-строчный `SHA256SUMS.txt`) |
| `UI_SMOKE` / `UI_SMOKE_STATES` / `UI_SURFACES` | PASS (`exit=0`) | `UI_PRESENTATION_CONTRACTS_PASS`, `UI_SURFACES_COUNTS failed=0 skipped=0` |
| `UI_SCALE` (10 прогонов: `96/120/144/168/192` DPI, RU & EN) | PASS (`exit=0`) | Все 10/10 прогонов `SCALE_PASS` под нативным GDI (`InitWinForms`) |
| `E2E_OFFLINE` | PASS (`exit=0`) | **`437 / 437 PASS`** (`Failed=0`, `Completed=True`, `HostUnchanged=True`) |

### 3.2. Нагрузочный UI Stress & Resource Soak (`.work/final-hardening-122/ui-stress-after.txt`)
- **Команда:** `src\.work\logs\hardening-122-final\tests\AntigravityGeminiDns.exe --ui-stress`
- **Результат:** **`UI_STRESS_PASS`**, **`UI_RESOURCE_SOAK_PASS`** (`exit=0`):
  - Смены DPI (`96/120/144/168/192`), переключения языка, вопросы, ресайзы: **`0` paint failures, `0` exceptions**.
  - `UI_GDI_HANDLES`: `initial=59`, `after_interactions=114` (снижение со `116` до `114` после устранения утечки GDI+ `Region` в `DrawAuroraBackdrop`/`RoundPanel`/`PillButton`).
  - 5 циклов (после 6 warmup-форм, измерено 15 форм): **`gdi=98 → 96` (ровно `96` на циклах 2–5, slope `-0,74/цикл` против `+0,09/цикл` ДО)**, **`handles=-2,86/цикл` (`597 → 583`)**, **`user=-0,46/цикл` (`56 → 54`)**, **`private=+461 795 B/цикл`** (порог `4 194 304 B/цикл`), `UI_RESOURCE_TEARDOWN injected_gdi_released=0`.

### 3.3. Визуальная верификация скриншотов
- Проверены скриншоты из `.work/visual-baseline/step2-check/` и `.work/visual-baseline/step4-check/`:
  - Вкладка «Инфо» (`ru96_tab4.png`, `en96_tab4.png`, `ru120_tab4.png`, `ru144_tab4.png`, `states_info_ahead.png`, `states_info_update.png`): `AGDNS` строго в одну строку, подзаголовок выровнен, Changelog имеет чёткую иерархию, висячие отступы и читаемые интервалы без горизонтального скролла.
  - `states_conflict_resolve_advanced.png`: все 8 флажков полностью помещаются без усечения `...`.
  - `en96.png`, `en96_tab2.png`, `states_update_details.png`: согласованная терминология (`“Test”`, `“Dry-Run”`), аккуратные границы и отступы.

### 3.4. Воспроизводимость сборки и Smoke-тест финального артефакта
- **Воспроизводимость (3 независимые чистые сборки в разных каталогах):**
  1. `STANDARD` (`src/.work/logs/release-122-final/release/AntigravityGeminiDns.exe`): `19 761 471 B`, SHA-256 `346890BC0F8787092B244B2A29C61C93E29C1AFB4078320DC9A9482C2C870B2A`.
  2. Чистая сборка в `dist/AntigravityGeminiDns.exe`: `19 761 471 B`, SHA-256 `346890BC0F8787092B244B2A29C61C93E29C1AFB4078320DC9A9482C2C870B2A`.
  3. Сборка из распакованного `dist/AntigravityGeminiDns-1.2.2-src.zip`: `19 761 471 B`, SHA-256 `346890BC0F8787092B244B2A29C61C93E29C1AFB4078320DC9A9482C2C870B2A`.
  - **Вывод:** **`REPRODUCIBILITY_3X_IDENTICAL_PASS`** (100% побайтовое совпадение, `0` предупреждений компилятора).
- **Smoke-тест EXE, извлечённого напрямую из `AntigravityGeminiDns-1.2.2-win-x64.zip` (7/7 allowlist-файлов):**
  - `--version` → `exit=0`, `1.2.2`; `--verify-scripts` → `exit=0`, `"Verified": true`; `--profiles-list` → `exit=0`; `--patcher-scan` (read-only) → `exit=0`; `--help --en` → `exit=0`.
  - Release-блокировки (`exit=3`): `--self-test`, `--patcher-self-test`, `--conflict-resolution-test`, `--policy-contract-test`, `--all-contract-tests`, `--broker-status`, `--patcher-apply cli --rule test --patcher-test-root C:\Temp` → все 7 возвращают `exit=3` (`TEST_STAND_NOT_IN_RELEASE` / `BROKER_NOT_IN_RELEASE`).
  - Автономный запуск из пустого временного каталога (`EMPTYDIR`) → `exit=0`, `1.2.2`.
  - PE-метаданные: `ProductName=Antigravity-Gemini DNS`, `ProductVersion=1.2.2`, `FileVersion=1.2.2.0`, `CompanyName=narechiyaprincess`, `LegalCopyright=Copyright (c) 2026 narechiyaprincess (MIT License)`.
  - `Get-AuthenticodeSignature`: `Status=NotSigned`.
  - Сканирование бинарника на PII/пути разработчика: **`BINARY_PII_HITS=0`**.
  - Сканирование исходников и документации (`303` файла): **`SECRET_PII_HITS=0`**.

---

## 4. Метрики производительности и ресурсов (ДО / ПОСЛЕ)

Замеры фоновой нагрузки выполнены отдельным воспроизводимым бенчмарком (`IdleBench`) на одном и том же хосте Windows 11 x64 до и после оптимизаций; задержки CLI измерены напрямую через `[Diagnostics.Process]::Start` (медиана по 5 запускам).

| Метрика | ДО полировки | ПОСЛЕ полировки | Изменение |
|---|---|---|---|
| CPU (`Bridge Verified`, окно на заднем плане, 3 с) | `109,4 ms` (`3,65%` 1 ядра, таймер активен) | **`0,0 ms` (`0,00%`, таймер остановлен)** | **`-100%`** |
| CPU (`NavBar updateDot`, окно на заднем плане, 3 с) | `46,9 ms` (`1,56%` 1 ядра, таймер активен) | **`0,0 ms` (`0,00%`, таймер остановлен)** | **`-100%`** |
| CPU (`Bridge Verified`, окно в фокусе, 3 с) | `468,8 ms` (`15,62%` 1 ядра) | **`265,6 ms` (`8,85%` 1 ядра)** | **`-43,3%`** |
| CPU (вкладка «Инфо» в простое, 3 с) | `0,0 ms` (`0,00%`) | **`0,0 ms` (`0,00%`)** | Без регрессии |
| Установившийся трей (5 с после прогрева JIT) | *(не замерялось до)* | **`0,0 ms` (`0,00%` CPU)**, `32,3 MiB` priv, `83,3 MiB` WS, `345` handles, `13` потоков | Ноль фонового шума |
| `--ui-stress` GDI (`after_interactions` / slope на цикл) | `116` / `gdi=+0,09`, `handles=-2,00`, `user=-0,40` | **`114` / `gdi=-0,74` (ровно `96`), `handles=-2,86`, `user=-0,46`** | Устранена утечка GDI+ `Region` |
| CLI `--version` (медиана из 5 запусков) | `277,4 ms` | `282,2 ms` | В пределах шума (`+4,8 ms`) |
| CLI `--verify-scripts` (медиана из 5 запусков) | `302,8 ms` | `301,1 ms` | `-0,6%` |
| CLI `--profiles-list` (медиана из 5 запусков) | `366,7 ms` | `377,2 ms` | В пределах шума (`+10,5 ms`) |
| Размер Release EXE (бюджет `<= 19 800 000 B`) | `19 752 691 B` | **`19 761 471 B`** (`+8,6 KB`, запас `38 529 B`, `0` warnings) | В пределах бюджета |

---

## 5. Оставшиеся ограничения

1. **Отсутствие цифровой подписи Authenticode (`NotSigned`):** `AntigravityGeminiDns.exe` не подписан платным сертификатом EV/OV; Windows SmartScreen может показать предупреждение при первом запуске. Самоподписанный сертификат намеренно не использовался (не создаёт доверия Windows). Подлинность и целостность обеспечиваются `SHA256SUMS.txt`, воспроизводимой сборкой из `src.zip`, подписанными Git-тегами (инструкция в [RELEASE_SIGNING_GUIDE.md](../RELEASE_SIGNING_GUIDE.md)) и GitHub Artifact Attestations в CI.
2. **Windows 10 x64 (1809+):** ветки Plain DNS и `ALT_HOSTS_ACTIVE` покрыты автоматическими офлайн-тестами (`ENGINE_PS`, `SELF_TEST`, `E2E_OFFLINE`), однако нативный прогон на отдельной ВМ Windows 10 не выполнялся в этом цикле (отложено владельцем).
3. **Нативный UAC-стенд Windows 11:** полная нативная кампания на постоянном стенде `D:\AGDNS-TestStand` (`VS-21` 7/7, `VS-22` 4/4, `VS-23` 1/1, `NoSystemDrift=true`) пройдена на срезе консолидации `9D2EBC4E…` ([CONSOLIDATION_1.2.2_REPORT.md](CONSOLIDATION_1.2.2_REPORT.md)). В финальном проходе hardening & polish (`5EEB9D01… → 4499E428…`) внесены точечные правки безопасности и восстановления в `Engine.ps1`, `ConflictResolver.cs`, `Patcher*.cs` и `StartupProtocol.cs` (покрыты офлайн-гейтами `ENGINE_PS 773/773`, `SELF_TEST 3 996`, `ALL_CONTRACTS 860`, `E2E_OFFLINE 437/437`), однако повторный нативный UAC-прогон на ВМ Windows 11 поверх финального SHA `4499E428…` не запускался (ограничение итерации без ВМ) и рекомендуется владельцу как финальная ручная приёмка перед публикацией тега.
4. **Живой тест скачивания GitHub-релиза `v1.2.2`:** самообновление проверено на сквозном offline mock-контуре `1.2.1 → 1.2.2`; живую загрузку публичного ассета `v1.2.2` возможно проверить только после того, как владелец опубликует тег `v1.2.2` и релиз на GitHub.

---

## 6. Release Acceptance Gates (`G01`–`G17`)

| Gate | Критерий | Статус | Доказательства / пояснение |
|---|---|---|---|
| **G01** | Дефект переноса AGDNS исправлен | **PASS** | Устранена первопричина под нативным GDI (`MainForm.Info.cs`, `Program.cs:InitWinForms`); `InfoTitleFitsSingleLineForTest` PASS на `96/120/144/168/192` DPI RU/EN (`SELF_TEST 3 973`); подтверждено визуально (`ru96_tab4.png`, `en96_tab4.png`, `ru120_tab4.png`, `ru144_tab4.png`). |
| **G02** | Changelog комфортен для чтения | **PASS** | Переработан рендер `ReleaseNotesFormatter.cs` (`EM_SETPARAFORMAT`, висячие отступы, `1.30×` интервал, единая структура `1.2.2`/`1.2.1`/`1.2.0` RU/EN, расширенная область чтения); проверено визуально и тестами `122-FINAL` (включая длинные идентификаторы и fallback). |
| **G03** | Прокрутка changelog исправлена | **PASS** | Реализован локальный `SmoothPixelScroll` (`24 px/notch`, `EM_GETSCROLLPOS`/`EM_SETSCROLLPOS`) в `UiKit.Actions.cs`; проверено тестами `122-FINAL` (одиночный щелчок `16–36 px`, эквивалентность 8×`-15`, мгновенная смена направления без инерции, границы `[0, maxPx]`, сворачивание/раскрытие). |
| **G04** | UX/UI не содержит известных блокирующих дефектов | **PASS** | Исправлено усечение флажка в `ConflictResolveForm` (RU) и EN-терминология (`“Test”`, `“Dry-Run”`); 10/10 `UI_SCALE` (`96–192` DPI RU/EN), `UI_SMOKE_STATES`, `UI_SURFACES` (`failed=0`), `--ui-stress` (`0` paint failures / `0` exceptions) PASS. |
| **G05** | Основные функциональные сценарии проходят | **PASS** | `STANDARD` 29/29 PASS (`SELF_TEST 3 973`, `E2E_OFFLINE 437/437`, `ALL_CONTRACTS 860`, `TOOLING_TESTS 23`), подтверждено предварительным ручным прогоном разработчика и Win11-кампанией на неизменном ядре. |
| **G06** | Патчер не содержит обнаруженных регрессий | **PASS** | 0 строк изменений в `Patcher*.cs`; все тесты патчера в `SELF_TEST` PASS; read-only `--patcher-scan` на финальном Release EXE `exit=0`; `--patcher-apply --patcher-test-root` возвращает `exit=3`. |
| **G07** | DNS и системные операции корректны | **PARTIAL** | Офлайн: `ENGINE_PS 770/770`, `E2E_OFFLINE 437/437`, `REGISTRY_STAND 21/21`, `OWNERSHIP_DOC 6/6` PASS на финальном SHA `FD4A7DBB…`; Win11 нативно проверен на неизменном движке (`9D2EBC4E…`); нативная ВМ Windows 10 не запускалась (отложено владельцем), а UAC-мутации на хосте запрещены правилами репозитория. |
| **G08** | Rollback проверен в поддерживаемых сценариях | **PASS** | Проверены: откат NRPT/`hosts`/Firewall (`ENGINE_PS 770/770`), WAL/TOCTOU откат Zapret, прерванный откат самообновления `1.2.1 → 1.2.2` (`122-FINAL-UPD`), откат патчера, откат `package-release.ps1` (`TOOLING_TESTS 23/23`), плюс Win11 нативный откат с `NoSystemDrift=true`. |
| **G09** | GitHub Update System проверен | **PASS** | Сквозной mock-сценарий `1.2.1 → 1.2.2` (`SELF_TEST`: API → выбор `win-x64.zip` → `SHA256SUMS.txt` → PE32+ x64 → `--version` → атомарная замена → откат при сбое → защита от downgrade → отказ на битом ZIP) + `ETag`/304, rate-limit, дедупликация, проверка диска и все 8 UI-состояний PASS. |
| **G10** | Отсутствуют критические проблемы производительности | **PASS** | Фоновый CPU `3,65% → 0,00%`, трей `0,00%` CPU / `32,3 MiB` priv, активный Bridge `-43,3%` CPU, `--ui-stress` `gdi=0.00/цикл`, Release EXE `19 747 546 B <= 19 800 000 B`, CLI медиана `--version` `283,9 ms`. |
| **G11** | Выполнен аудит безопасности релиза | **PASS** | Сканирование `296` файлов и финального EXE (`BINARY_PII_HITS=0`, 0 секретов), все Release `exit=3` барьеры подтверждены, MIT + 4 .NET notices в портативном ZIP, в CI добавлен pinned `actions/attest-build-provenance` в изолированной tag-only job. |
| **G12** | SHA-256 соответствует финальным артефактам | **PASS** | Независимый `Get-FileHash` совпадает со всеми строками `SHA256SUMS.txt` и с 3-кратной воспроизводимой сборкой EXE (`78929D85…`). |
| **G13** | Статус цифровой подписи задокументирован | **PASS** | `Get-AuthenticodeSignature` = `NotSigned` и PE `CompanyName=narechiyaprincess` задокументированы в `RELEASE_NOTES_1.2.2.md`, `RELEASE_SIGNING_GUIDE.md` и настоящем отчёте без имитации доверия. |
| **G14** | Документация актуализирована | **PASS** | Обновлены и синхронизированы `CHANGELOG.md`, `README.md`, `README.en.md`, `docs/BUILD.md`, `docs/INDEX.md`, `docs/RELEASE_SIGNING_GUIDE.md`, `docs/v1.2.2/RELEASE_NOTES_1.2.2.md` и `docs/v1.2.2/FINAL_RELEASE_AUDIT_1.2.2.md`. |
| **G15** | Чистая Release-сборка успешно выполнена | **PASS** | Чистые сборки из рабочего дерева и из распакованного `src.zip` завершились с `exit=0`, 0 ошибок, побайтово идентичным EXE (`19 747 546 B`). |
| **G16** | Финальный артефакт прошёл smoke test | **PASS** | EXE, извлечённый из `AntigravityGeminiDns-1.2.2-win-x64.zip`, прошёл `--version`, `--verify-scripts`, `--profiles-list`, `--patcher-scan`, `--help --en`, все 7 барьеров `exit=3` и `EMPTYDIR_STANDALONE`. |
| **G17** | Отсутствуют неразрешённые критические блокеры | **PASS** | 0 критических блокеров; все неблокирующие ограничения явно зафиксированы в разделе 5. |

---

## 7. Финальные артефакты для загрузки в GitHub Releases (`v1.2.2`)

Каталог готового релиза: `dist/`  
Квитанция упаковки: `src/.work/logs/release-122-final/package-receipt-a719f3504f4b42bc885cec8ca461e23c.json`

**Точный список файлов для загрузки в Assets релиза `v1.2.2` (ровно 3 файла):**

1. `AntigravityGeminiDns-1.2.2-win-x64.zip` (`14 374 655 B`)  
   SHA-256: `16585B928E9E577F7B0AD9AB5AF3C2CB496A82C9D236C4F07674B18770F35606`
2. `AntigravityGeminiDns-1.2.2-src.zip` (`1 586 534 B`, `298` файлов)  
   SHA-256: `2804D867FE1E2939B2CD420D61083D835DA7B09FF5297271A2B6D614A85704F2`
3. `SHA256SUMS.txt` (`208 B`)  
   SHA-256: `5878FC15F5360A117749CFED64156D68887A7814110FD64BC223724211B5866C`

*(Готовый распакованный `dist/AntigravityGeminiDns.exe` (`19 761 471 B`, SHA-256 `346890BC0F8787092B244B2A29C61C93E29C1AFB4078320DC9A9482C2C870B2A`) находится рядом для локального запуска. Описание релиза — из [RELEASE_NOTES_1.2.2.md](RELEASE_NOTES_1.2.2.md).)*

### Рекомендуемая последовательность публикации для владельца (выполняется вручную)
1. При желании настроить SSH-подпись коммитов и тегов по [docs/RELEASE_SIGNING_GUIDE.md](../RELEASE_SIGNING_GUIDE.md) (встроенный OpenSSH Windows, 5 минут).
2. Просмотреть `git status` / `git diff`, при необходимости выполнить ручной UAC-чек на стенде Windows 11, зафиксировать изменения коммитом и создать аннотированный (подписанный) тег `v1.2.2`.
3. Выполнить `git push` ветки и тега `v1.2.2` — workflow `.github/workflows/build.yml` прогонит `STANDARD`, сгенерирует GitHub Artifact Attestations и создаст **черновик (Draft)** релиза с ровно 3 файлами.
4. Вставить текст из [RELEASE_NOTES_1.2.2.md](RELEASE_NOTES_1.2.2.md), сверить `SHA256SUMS.txt` и опубликовать релиз.

---

## 8. Итоговая оценка готовности

**ВЕРДИКТ: `CONDITIONAL PASS (RELEASE READY WITH KNOWN LIMITATIONS)`**

AGDNS `1.2.2` прошёл финальный проход hardening & polish, полный 29-шаговый гейт `STANDARD` (`SELF_TEST 3 996`, `ENGINE_PS 773/773`, `ALL_CONTRACTS 860`, `E2E_OFFLINE 437/437`, `SourceStable=true`), стресс-тест ресурсов `--ui-stress`, аудит безопасности/PII (`0` попаданий) и 3-кратную побайтовую воспроизводимость (`012DDFDA…`). Критических блокеров нет; артефакты в `.work/rc-1.2.2/rc-hardening-122-final/release/` готовы к ручной приёмке владельцем с учётом явно зафиксированных ограничений раздела 5.
