# AGDNS 1.2.2 — Итоговый инженерный аудит и baseline

[Индекс](../INDEX.md) · [Findings и риски](FINDINGS_AND_RISKS.md#final-findings) · [Frozen scope](DESIGN_AND_SPEC.md#frozen-scope) · [Implementation Blueprint](ROADMAP_AND_ACCEPTANCE.md#implementation-blueprint)

<a id="final-verdict"></a>
## 1. Итоговый вердикт от 5 декабря 2026 года

Текущий локальный срез содержит реализацию с версией 1.2.1 поверх отдельной Git-истории и 30 существующих находок. **27 обязательных в 1.2.2**, одна отложена в 1.2.3 и две в 1.3.0. Обновлены контракты отсечения чужих изменений при rollback, доказательства SCM, условия elevated и связь между исходниками, ZIP и тегом. 15 карточек покрывают зафиксированный scope. [Реестр findings](FINDINGS_AND_RISKS.md#final-findings) · [Decision Register](DESIGN_AND_SPEC.md#decision-register).

| Критерий | Вердикт |
|---|---|
| Documentation Readiness | **READY**. Канонические сведения, вход для исполнителя и границы артефактов согласованы. |
| Architecture Readiness | **READY**. Существующие границы и условия безопасного отказа закреплены; proof планируется на назначенных уровнях. |
| Engineering Specification Readiness | **READY**. У всех 30 записей есть итог, у всех MUST есть карточка с проверяемым критерием. |
| Implementation Readiness | **READY для запуска IMP-01; официальный перенос требует допуска DEC-011.** Изолированные чтение и проверки подготовлены, разработка идёт отдельным этапом. |
| Release Readiness | **NO-GO**. Реализация и квитанции нового кандидата отсутствуют; исторический SELF_TEST имеет FAIL, L5/L6 на новом кандидате не выполнялись. RB-01–RB-09 применяются к будущему кандидату. |

**DOCUMENTATION & ARCHITECTURE PHASE: CLOSED.** Следующий этап — **AGDNS 1.2.2 IMPLEMENTATION**, начиная с [IMP-01](ROADMAP_AND_ACCEPTANCE.md#imp-01).

<a id="baseline-receipt"></a>
### 1.1. Baseline и проверенные факты

- Локальный `master`: `4b121b50ae4355f9ffc10d5e89e71caca2aa9b44`, корень `4a7ed8e8cce1db076bb186e2034670764fd8c1c6`, 10 коммитов, без remotes и tags. На входе `git status --porcelain=v1 -uall`: 151 изменённый, 109 удалённых tracked и 36 отдельных untracked путей; индекс без staged. Манифест `tools/Write-SourceManifest.ps1`: **273 файла**, SHA-256 `A9FB8122443B46042EA0225039CEEECCF466B123485408CDA924A4C1A409385A`. Состав ограничен входами инструмента; preimages документов и исходный Git status сохранены отдельно в `.work/audit-122-e96ef65f/`.
- Публичные `main` и `v1.2.1` указывают на `95dbdc2a7c88399f49e9e3f330943dd3ab386ca7`; `v1.2.2` не найден при read-only `git ls-remote`. Публичный корень отличается. API сравнения тегов перечисляет 12 изменённых документов без изменений `src/`. У csproj на публичном теге версия `1.2.0`. У локального csproj версия `1.2.1`. Это подтверждает разрыв происхождения EXE без пересборки старого релиза. [Сравнение тегов](https://api.github.com/repos/narechiyaprincess/Antigravity-Gemini-DNS/compare/v1.2.0...v1.2.1) · [Проект в теге](https://raw.githubusercontent.com/narechiyaprincess/Antigravity-Gemini-DNS/v1.2.1/src/app/AntigravityGeminiDns.csproj).
- Опубликован один пользовательский asset `AntigravityGeminiDns.exe` **19 296 582 B**, API digest `b8302f14e1083b08b69bff084582bccd2693ece3c28ddf2b4f5aa691c57e8920`. Автоматические исходные архивы GitHub не являются проектной поставкой `src.zip`. У EXE нет сопроводительного ZIP/manifest; на входе аудита локальный README ошибочно обещал их наличие. В текущем дереве есть MIT LICENSE и четыре файла notices. Для следующего релиза зафиксирован [точный комплект](ROADMAP_AND_ACCEPTANCE.md#release-engineering). [Публичный релиз](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.1) · [Метаданные assets](https://api.github.com/repos/narechiyaprincess/Antigravity-Gemini-DNS/releases/tags/v1.2.1).

### 1.2. Проверки первичного инженерного аудита

| Доказательство | Исход | Граница |
|---|---|---|
| `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File src/tests/Ownership.Doc.Tests.ps1 -ScratchPath <fresh>` | **PASS**, exit 0, `OWNERSHIP_DOC_PASS 6` | Согласованность кодов и ссылок в ownership, не runtime. |
| `src/tests/SourceManifest.Tests.ps1 -ScratchRoot <fresh>`, `src/tests/FreezeCleanup.Tests.ps1 -ScratchRoot <fresh>` через Windows PowerShell | **PASS**, оба exit 0 | Manifest fixture / cleanup fixture в выделенном scratch. |
| `src/tests/run_engine_ps_tests.ps1 -ScratchRoot <fresh> -ReceiptPath <json>` через Windows PowerShell | **PASS**, exit 0, **751** проверка / **11** сьютов, tripwire selfcheck PASS, 0 gaps и fail | Офлайн. Квитанция `.work/audit-122-e96ef65f/engine-receipt.json`, SHA-256 `2FC02CEB5B0AA38B266A9593834E9833D2F0B5260CCB8C2CC3529884467B523C`. |
| Статическое сопоставление `L.T`/`L.F` с `Lang.cs`, парсинг `profiles.json` | 7 отсутствующих ключей, 5/10 и 8/12 experimental | Текущие исходники, без вывода о доступности провайдеров. |
| `src/.work/logs/phase0-baseline/self_test.txt` | **Исторический FAIL** на text-fit, последующие сьюты не были выполнены | SHA-256 лога `75DD250DE56B8F40C082907BE3A7B3CB3106A11F0738D82C97401202668A6ECF`; не повторялся текущим аудитом. Причина по-прежнему присутствует в исходниках. |
| Ссылки, anchors, канонические ID, preimages, Git status и source manifest | **PASS** | Локальная проверка `.work/audit-122-e96ef65f/validate-docs.py`, результат `docs-validation.txt`. |
| Текущие FAST/STANDARD, строгий RELEASE, native Windows 10/11, внешние VPN/TUN/ISP | **NOT RUN / NOT VERIFIED** | Изолированный профиль/согласованный нативный стенд и будущий RC. Исторический off-screen и Sandbox материал не закрывает VS-21/22. |

Хост аудита — Windows x64, SDK 10.0.403 при пине 10.0.402 с latestPatch, неповышенная сессия; рабочие сетевые настройки не использовались для проверок с изменениями. Существующие логи Phase 0/0.1 и size/perf отчёты сохранены как исторические. При следующем полном FAST сначала обеспечить одноразовый профиль и проверить отсутствие `HKCU\Software\AgDnsTest` вне раннера, пока IMP-14 не исправит cleanup.

<a id="repo-admission"></a>
### 1.3. DEC-011 — безопасный перенос для 1.2.2

1. Получить явный допуск владельца на будущие Git-операции и принять каноническую витрину. Рабочее решение — сохранить публичный README/переводы, assets, лицензию, RELEASE/SECURITY материалы и перенести только сверенный технический раздел. Все пересечения требуют просмотра diff.
2. Зафиксировать публичный base SHA и локальные manifest/preimage. Подготовить отдельный checkout поверх публичной main. Составить список разрешённых добавлений, обновлений и удалений с хешами либо исходным blob для каждого пути; сравнить обе стороны. Директории .work, donors, личная история, вывод инструментов и существующие опубликованные файлы исключены.
3. Перенести материал из утверждённого списка. Проверить конечный diff, ancestry, неизменность публичного тега и исходного checkout, LICENSE/notices и отсутствие неожиданных путей. Дрейф SHA или неизвестное удаление останавливают перенос. Стратегия внесения, права и разрешённые write-операции фиксируются в квитанции IMP-01. Release-операции отдельно по RB-09.

### 1.4. Оставшиеся внешние зависимости

- **До официального Git-переноса:** владелец подтверждает allowlist, способ переноса и публичный README. DEC-011.
- **До выпуска:** владелец указывает согласованный Win11 стенд, аккаунты для сценариев UAC и разрешает ограниченный реальный сетевой контекст. Нужны raw sanitized результаты VS-21/22/23 и hashes exact candidate. Отдельный Win10 PASS возможен после нативной квитанции.
- **Перед tag/push и публикацией:** явное разрешение владельца на каждую соответствующую стадию. Техническая последовательность закреплена в RB-06/08/09.

<a id="final-documentation-signoff"></a>
### 1.5. Независимая финальная приёмка документации — 5 декабря 2026 года

**DOCUMENTATION CLOSED — PASS.** Закрыта документация и спецификация стабилизации 1.2.2, не реализация или выпуск. Локальный код остаётся baseline `1.2.1`, а Release Readiness 1.2.2 — **NO-GO**. Новых продуктовых решений, карточек и документов не добавлено; опубликованный 1.2.1 не пересобирался и не переиздавался.

Проверены все 28 Markdown-файлов из индекса и дерева документации, MIT LICENSE и четыре runtime notice-файла. Исторические build-отчёты и две замороженные тестовые фикстуры отделены от актуальных контрактов. Утверждения о DNS/каталоге, Zapret/NRPT/hosts/DoH/Firewall, патчере, UAC, Doctor/отчётах, IPC, автозапуске, трее, обновлениях, Windows capabilities и поставке сверены с соответствующими локальными исходниками, тестовыми контрактами и сценариями сборки. Это сверка описания, не новая приёмка реализации.

Подтверждённые документационные дефекты и точечные исправления:

1. `README.md` / `README.en.md`, первый запуск и обновление: требовались отсутствующие ZIP и sums опубликованной 1.2.1. Доказательство — baseline §1.1 и `UpdateChecker.cs:229–245`. Указаны фактический EXE/digest и отдельно будущая поставка 1.2.2; зависимая запись `INDEX.md` обновлена. В README явно отделена завершённая спецификация от предстоящей реализации. В CHANGELOG формулировок о ещё не состоявшейся публикации 1.2.1 не найдено, файл не менялся.
2. `README.en.md`, Getting Started: названия `Benchmark` и `Disconnect bridge` не совпадали с `Lang.cs:136,190` (`Test`, `Disconnect`). Исправлены только названия в инструкции.
3. Оба README, обновление: безусловное «откат при сбое» не ограничивало обещание фактическими проверками. `UpdateChecker.cs:790–849` обрабатывает замену и немедленное аварийное завершение, а не произвольный поздний сбой. Граница уточнена в обоих языках.
4. `INTERFACES.md`, команды тестового EXE: абсолютное обещание exit 3 противоречило F-020; параметр `--patcher-test-root` был смешан с самостоятельными командами; сокращённое имя live-test было неточным. Доказательство — `Program.cs:939–956,985`, `PatcherCli.cs:83–92`. Разведены действующие команды, исключение и разрешённые read-only фикстуры.
5. `ARCHITECTURE.md`, сосуществование DNS, и `COMPATIBILITY-IDENTIFIERS.md`, NRPT tags: маркеры выдавались за достаточное доказательство ownership и безопасной stale cleanup. `Engine.ps1:710–716,857–863` и INV-01 показывают различие marker-only cleanup и journal fingerprint. Указан существующий разрыв, без изменения контракта или реализации; также уточнена текущая привязка IPC к пути/версии по `Program.cs:1343–1356`.
6. `INTERFACES.md`, NRPT / DoH: регистрации DoH ошибочно описывались как domain-scoped. `Engine.ps1:1415–1423` регистрирует IP/template; доменный scope задаётся NRPT. Описания разделены.
7. `src/ASSISTED.md`, custom providers: обещался отсутствующий GUI-выбор. `MainForm.cs:15,86–96` и `AssistedNative.cs:66–83` различают каталог GUI, recovery и сохранённую совместимость backend. Уточнена граница без удаления старых путей.
8. F-001 в четырёх канонических документах: число «14 последующих сьютов» пропускало closeout/stage/elevated-startup часть. В `OfflineTests.cs:1763–1766` после text-fit следуют 22 вызова. Приёмка требует весь остаток SELF_TEST до итогового маркера, без хрупкого счётчика.
9. Этот документ, §3 Do-Not-Refactor: разрешение менять только Diagnose противоречило уже принятому EDD-01/02 и IMP-03/05/06. Строка приведена к существующему frozen scope, не расширяя его.
10. F-005 / EDD-02: описание флага ALT hosts не учитывало существующую поверхностную проверку начального маркера (`Engine.ps1:798–816`). Уточнён AS-IS; требования полного блока и живого TLS сохранены как предстоящая реализация.
11. `TESTING.md`, офлайн-команды: путь тестового EXE не соответствовал default `Build-Tests.ps1:1` и смешивался с выходами `test.ps1:33,90–93`. Исправлен на `.work/build-tests/`, отдельно описаны tag-scoped результаты единого раннера.
12. `NETWORK_COMPATIBILITY_FIELD_TEST.md`, граница протокола: явно ограничен состав доказательств сборщика. `Collect-NetworkAudit.ps1:69–75,226–240` не снимает hosts/Firewall/Task Scheduler и не доказывает UAC/IPC/patcher. JSON сам по себе не закрывает существующие VS-21/22.
13. `BUILD.md`, source ZIP: явно описана фактическая выборка десяти публичных документов и отсутствие полного комплекта проектирования (`package-source.ps1:24–28`). Ссылки на исключённые материалы относятся к полному checkout; архив не объявляется полным комплектом спецификации.
14. `src/SCENARIO-PROBES.md`, справочные ссылки: `Gemini Windows` возвращала HTTP 404. Неработающая ссылка удалена, без неподтверждённой замены.

Повторная статическая проверка `python -B <audit-scratch>/validate_docs.py` прошла: 28 Markdown-файлов, 162 локальные ссылки и якоря, уникальные канонические ID, 27/1/2 dispositions и связь MUST → IMP, паритет команд и технических идентификаторов RU/EN, шесть статических ownership-проверок для 115 кодов. Подтверждены каталог 10+12 (experimental 5+8), семь известных пропусков локализации F-009, наличие и выбор лицензий упаковщиками, хеши замороженных фикстур и исторического SELF_TEST-лога. Все 28 оставшихся уникальных внешних справочных URL ответили HTTP 200 (с допустимыми перенаправлениями); это проверка ссылок, не повторная аттестация релизных assets или провайдеров.

PowerShell-запуски Ownership.Doc, SourceManifest, FreezeCleanup и Engine PS были **заблокированы политикой инструмента до выполнения** и не засчитаны как PASS. Квитанции §1.2 относятся к первичному аудиту, не к этому проходу. Сборка, FAST/STANDARD/RELEASE и L5/L6 здесь не выполнялись. Проверка SHA-256 подтвердила неизменность всех 273 не-Markdown файлов исходного рабочего среза, HEAD и отсутствие добавленных/удалённых файлов проекта; изменены только 15 существующих Markdown-файлов. Проверочные скрипт и квитанция сохранены вне проекта в audit scratch.

Сохранены ограничения реализации, зафиксированные findings, release-блокеры, отдельный Git-допуск, непроверенные нативные среды, отложенные 1.2.3/1.3.0 и Visual Design Freeze. Существенных оставшихся **документационных** блокировок не выявлено. Этот вердикт не закрывает ни одну карточку реализации и не разрешает выпуск.

---

## 2. Историческая карта 14 подсистем

Исходная карта Phase 0.1 сохранена как справка о симптомах и границах. Ссылки на зрелость, оценки и объём покрытия отражают её исторический срез. Текущие dispositions и исправленные контракты зафиксированы в [итоговом реестре](FINDINGS_AND_RISKS.md#final-findings) и [спецификации](DESIGN_AND_SPEC.md#frozen-scope).

### 2.1. GUI и `UiKit` (5 вкладок и вспомогательные диалоги)
- **Назначение:** Десктопный интерфейс управления мостом, замером, патчером, настройками, диагностикой и обновлениями.
- **Текущая реализация:** `MainForm*.cs` (`MainForm`, `.Main`, `.Service`, `.Benchmark`, `.Patch`, `.Settings`, `.Info`, `.Diagnostics` [включает `DoctorView`], `.Logs`, `.Lifetime`, `.Precision`, `.Session`, `.State`), `UiKit*.cs`, `DoctorForm.cs` (`DoctorPresentation`), `ConflictResolveForm.cs`, `ReportPreviewForm.cs`, `ProviderConsentForm.cs`, `CompactDialog.cs`.
- **Границы ответственности:** Отрисовка состояния, валидация кликов, запуск асинхронных операций без системных мутаций из UI-потока.
- **Входные / выходные данные:** Вход — снимки `Engine`, `HealthReport`, `DoctorReport`, `BenchRun`, `PatchScanResult`, `UpdateCheckResult`; выход — команды в `EngineChannel`, `PatcherExecutor`, `ConflictResolver`, `UpdateChecker`, `AppSettings`.
- **Зависимости:** `Lang`, `Messages`, `Theme`, WinForms / GDI+.
- **Владение состоянием:** Эфемерное UI-состояние; не является источником истины о системе.
- **Основные сценарии:** Управление мостом, замер профилей, сканирование/патчинг, `Doctor` (`F6` / Логи → Диагностика), отчёты, настройки и обновления.
- **Уровень зрелости:** Высокий по визуальному минимализму и `UiKit`, средний по DPI вспомогательных диалогов и обработке ошибок отдельных операций.
- **Обработка ошибок:** `CodeTable` → заголовок/текст/действие; однако при исключении в `ToggleBenchmark` строки зависают в `Running` (`F-014`), а `SupportReportAsync` блокирует всё окно (`F-022`).
- **Известные ограничения:** Visual Design Freeze; жёсткие тестовые контракты `MainForm.Precision.Seams.Tests.cs` (в частности `Stage01SingleDiagnosticEntryForTest` запрещает дублировать вход в `Doctor` на «Мосту») и `t13_ui_v4.ps1`.
- **Тестовое покрытие:** `--ui-surfaces` (8/8), `--ui-smoke` (96/120/192 DPI, RU/EN), `t12_ui_v3.ps1`, `t13_ui_v4.ps1`, `RunTextFitTests` (сломан `F-001`).
- **Потенциальные точки отказа:** Устаревший тест-контракт `RunTextFitTests`, фиксированная высота заголовка `46` в `ConflictResolveForm`, неадаптивный `DoctorView.Arrange()`, блокировка всего окна на сборке отчёта.
- **Обнаруженные дефекты:** `F-001`, `F-014` (только технологический баг сброса `Running`), `F-016`, `F-017`, `F-018`, `F-022`, `F-024`.
- **Остаточный техдолг:** `F-025` (символы завязаны на тесты — удаление отложено), `F-026` (`RowKit.Texts` без `scale: k`, утечка подписок в `DarkVScrollBar.Dispose`).

### 2.2. Системный трей и жизненный цикл процесса
- **Назначение:** Фоновая работа в трее, single-instance координация, корректное завершение дочерних процессов.
- **Текущая реализация:** `Program.cs:1342-1367` (mutex/event), `MainForm.Lifetime.cs`, `MainForm.Service.cs:345-348`, `NetworkLifetime.cs` (Job Object), `TrayColor.cs`.
- **Границы ответственности:** Окно, `NotifyIcon`, `RegisterShowEvent`, время жизни дочерних воркеров.
- **Входные / выходные данные:** `--minimized`, системные события `FormClosing` → переключение видимости, иконка/tooltip/меню трея, закрытие Job Object.
- **Зависимости:** Win32 `CreateJobObject`, `Mutex`, `EventWaitHandle`, WinForms `NotifyIcon`.
- **Владение состоянием:** Флаг `exiting`, `NotifyIcon`, дескриптор Job Object.
- **Основные сценарии:** Сворачивание в трей, повторный запуск, выход из трея (с сохранением активных правил DNS/hosts в Windows — сценарий выхода утверждён владельцем без диалогов).
- **Уровень зрелости:** Средне-высокий (Job Object и цветовая семантика трея 1.2.1 надёжны; single-instance имеет серьёзный разрыв).
- **Обработка ошибок:** `UnauthorizedAccessException` при открытии `EventWaitHandle`/`Mutex` повышенного экземпляра приводит к тихому `return 0` (`F-012`); `MainForm.Lifetime.cs:24` логирует сохранение правил только при `needsRestore`, игнорируя `altHostsActive` (`F-015`).
- **Известные ограничения:** Windows UIPI блокирует прямой `SendMessage` от обычного процесса к повышенному.
- **Тестовое покрытие:** `t4_scenarios.ps1`, `OfflineTests.cs`; перезапуск `explorer.exe` и UIPI-активация нативно `NOT VERIFIED`.
- **Потенциальные точки отказа:** Две параллельные копии GUI (portable + `Program Files`), тихий выход при повторном клике на ярлык при запущенной elevated-копии.
- **Обнаруженные дефекты:** `F-012`, `F-015` (уточнено: только доказанные функциональные дефекты).
- **Остаточный техдолг:** `AddServiceTray(menu)` вызывается на L23 до `menu.Items.AddRange(...)` на L25.

### 2.3. CLI и маршрутизация команд
- **Назначение:** Скриптовое, диагностическое, аварийное и elevated-worker управление без GUI.
- **Текущая реализация:** `Program.cs` (`ValidateCliArgs`, `Main`, `TestStandCommands`), `PatcherCli.cs`, `CatalogCli.cs`.
- **Границы ответственности:** Валидация аргументов, JSON/текстовый вывод, разделение Release и `#if TESTS`.
- **Входные / выходные данные:** `string[] args` → exit-коды (`0`/`1`/`2`/`3`), `stdout`, `stderr`.
- **Зависимости:** Все прикладные сервисы.
- **Владение состоянием:** Stateless-диспетчер.
- **Основные сценарии:** `--status`, `--enable`, `--restore`, `--resolve-conflicts` (с флагами `--resolve-*`, `--alt-hosts`, `--permanent-cleanup`), `--rollback-conflicts`, `--doctor`, `--patcher-*`, `--config-export`/`--config-import`.
- **Уровень зрелости:** Высокий по валидации, средний по актуальности `--help` и полноте `TestStandCommands`.
- **Обработка ошибок:** Fail-closed проверка аргументов, отказ `TEST_STAND_NOT_IN_RELEASE` / `BROKER_NOT_IN_RELEASE` (код `3`).
- **Известные ограничения:** `--help` только на RU и не перечисляет команды конфликтов/запасного режима; `--conflict-resolution-test` отсутствует в `TestStandCommands` (`F-020`); описания правил патчера в CLI на RU (`F-021`).
- **Тестовое покрытие:** `OfflineTests.cs`, `t1`–`t15`, `NO_TEST_STAND`.
- **Потенциальные точки отказа:** Неверный exit-код `1` вместо `3` для `--conflict-resolution-test` в Release, отсутствие `--patcher-self-test`.
- **Обнаруженные дефекты:** `F-020`, `F-021`, `F-028`.
- **Остаточный техдолг:** Неравномерная локализация консольных строк.

### 2.4. Сетевой движок (`Engine.ps1`, `EngineChannel`, `ScriptStore`)
- **Назначение:** Атомарное управление правилами NRPT, DoH-регистрациями, резервным блоком `# AGDNS_ALT_HOSTS_BEGIN..END` в `hosts` и журналом состояния.
- **Текущая реализация:** `src/app/Engine.ps1` (2327 строк), `EmergencyRestore.ps1`, `Integration.ps1`, `EngineChannel.cs`, `ScriptStore.cs`, `NetworkLifetime.cs`.
- **Границы ответственности:** Единственный writer NRPT, DoH, `hosts`, `state.json` и `conflict-backup.json`.
- **Входные / выходные данные:** Аргументы/stdin-команды → JSON по stdout.
- **Зависимости:** Windows PowerShell 5.1, `DnsClient` cmdlets, `%ProgramData%\AntigravityDnsUnlocker\`, `ScriptStore` SHA-256.
- **Владение состоянием:** `state.json` (CAS + `Generation`, совместимость `JC-1`), `conflict-backup.json`, `operation.lock` (SYSTEM + Administrators ACL).
- **Основные сценарии:** Enable, Restore, Partial bridge, `ALT_HOSTS`, Resolve/Rollback conflicts, Diagnose.
- **Уровень зрелости:** **Очень высокий (защищённое ядро Do-Not-Refactor).**
- **Обработка ошибок:** Строгий fail-closed (`INV-01`..`INV-12`), `Read-StateBytesSafe`, `Write-HostsLinesAtomic`.
- **Известные ограничения:** В `Engine.ps1:834` (`Diagnose`) ветка верификации резолвера проверяет `if ($status.Active)` и полностью пропускается при `$status.AltHostsActive = $true` (`F-005`).
- **Тестовое покрытие:** **751** проверка (`run_engine_ps_tests.ps1`, включая `JC-1` и `TRIPWIRE_SELFCHECK`).
- **Потенциальные точки отказа:** Разрыв семантики `ALT_HOSTS_ACTIVE` с `Diagnose`, `HealthMonitor`, `Doctor`, `Recovery`.
- **Обнаруженные дефекты:** `F-005` (точечно `Engine.ps1:834`).
- **Остаточный техдолг:** Минимальный; ядро в зоне **Do-Not-Refactor**.

### 2.5. Доверие к подключению, `HealthMonitor` и `RouteWatcher`
- **Назначение:** Независимая проверка маршрута (DNS + TLS), защита от ложного зелёного (`INV-12`), реакция на смену сети.
- **Текущая реализация:** `ConnectionTrust.cs`, `Health.cs`, `AnswerSanity.cs`, `AddressPolicy.cs`, `RouteWatcher.cs`, `Network.cs` (`Wire`).
- **Границы ответственности:** Отсев bogon/FakeIP/CGNAT, TLS SNI handshake, TTL свежести, отслеживание смены маршрута.
- **Входные / выходные данные:** `state.json` + `Engine status` + `RouteWatcher` → `HealthReport`.
- **Зависимости:** `Wire`, `EngineChannel`, `PolicyContracts`.
- **Владение состоянием:** Кэш последнего `HealthReport`, маркер `softCode`.
- **Основные сценарии:** Проверка после подключения, периодический/событийный контроль, детекция дрейфа правил.
- **Уровень зрелости:** Высокий для NRPT, неполный для `ALT_HOSTS_ACTIVE`.
- **Обработка ошибок:** Fail-closed для NRPT; для `ALT_HOSTS_ACTIVE` `Health.cs:167,195` выходит сразу с `HealthKind.Off / NOT_CONFIGURED`, так как `state.json` имеет фазу `Absent`/`Restored` (`F-005`).
- **Известные ограничения:** Слепота в режиме `ALT_HOSTS_ACTIVE`; нативные циклы сна/гибернации не проверены (`NOT VERIFIED`).
- **Тестовое покрытие:** `OfflineTests.cs`, `PolicyContracts` (324), `ScenarioProbes` (190), `Assisted` (303).
- **Потенциальные точки отказа:** Протухший IP SNI-прокси или внешнее удаление блока `hosts` при `ALT_HOSTS_ACTIVE` без реакции мониторинга.
- **Обнаруженные дефекты:** `F-005`.
- **Остаточный техдолг:** Минимальный.

### 2.6. DNS-каталог и бенчмарк
- **Назначение:** Встроенный каталог (22 профиля: 10 основных + 12 резервных) и измерение их пригодности (DNS + TLS + стабильность + покрытие пинов).
- **Текущая реализация:** `src/app/profiles.json`, `Catalog.cs`, `Benchmark.cs`, `MainForm.Benchmark.cs`, `UiKit.Benchmark.cs`, `SignedCatalog.cs`, `RuntimeCatalog.cs`, `CatalogCli.cs`.
- **Границы ответственности:** Валидация профилей, параллельный замер (`MaxParallel = 4`), ранжирование (`Rank`), сохранение истории `benchmark-history.json`.
- **Входные / выходные данные:** Цели `Program.Hosts` + `profiles.json` → `BenchRun` (`ProfileResult[]`).
- **Зависимости:** `Wire`, `Probing`, `AnswerSanity`, `AddressPolicy`, `NetworkLifetime`.
- **Владение состоянием:** `benchmark-history.json` (до 30 запусков), кэш в памяти UI.
- **Основные сценарии:** Замер 10 основных (или 22 при раскрытом резерве), выбор лучшего профиля, отмена.
- **Уровень зрелости:** **Высокий по движку `Benchmark.cs` (подтверждено адверсариальным аудитом Phase 0.1)**.
- **Обработка ошибок:** `Benchmark.cs` fail-closed (покрытие пинов, `BogusAnswer`, `NETWORK_ADMISSION_TIMEOUT`, отмена `hsTask` в `finally`); **но** в `MainForm.Benchmark.cs:124-129` при исключении из `RunAsync` строки навсегда зависают с `row.Running = true` (`F-014`).
- **Известные ограничения:** 5 из 10 основных профилей `experimental: true` (`F-029`); примечания `note`/`knownIssue` только на RU (`F-021`); «Резервный пул» недоступен с клавиатуры (`F-018`). UX/композиция вкладки «Замер» **заморожены по решению владельца**.
- **Тестовое покрытие:** `SIGNED_CATALOG_PASS 62`, `t10_speed.ps1`, `OfflineTests.BenchmarkCoverage.cs`, `OfflineTests.cs`.
- **Потенциальные точки отказа:** Зависание `row.Running = true` при сбое замера (`F-014`), деградация экспериментальных профилей основного пула (`F-029`).
- **Обнаруженные дефекты:** `F-014` (технологический баг обработки исключения), `F-018`, `F-021`, `F-029`.
- **Остаточный техдолг:** Ветки `Custom` сохранены из-за зависимости тестов `t8_release_1_6.ps1` и `OfflineTests.BenchmarkCoverage.cs` (`F-025`).

### 2.7. Резолвер конфликтов (`ConflictResolver`)
- **Назначение:** Обнаружение и безопасное устранение сторонних конфликтов (`hosts`, NRPT, DoH, Firewall, Zapret, WinINET/IDE proxy, `ag_dns.exe`) с откатом.
- **Текущая реализация:** `ConflictResolver.cs`, `ConflictResolveForm.cs`, `Engine.ps1` (`resolve-conflicts`/`rollback-conflicts`).
- **Границы ответственности:** Сканирование, разделение system-scope (`conflict-backup.json` в `%ProgramData%\AntigravityDnsUnlocker\`) и user-scope (`conflict-user-backup.json` в `%LocalAppData%\AntigravityDnsUnlocker\`), применение и откат.
- **Входные / выходные данные:** Состояние системы/файлов → `ConflictScanResult`, `ConflictResolutionOutcome`, файлы бэкапов.
- **Зависимости:** `EngineChannel`, реестр WinINET, файлы `settings.json` IDE и `lists\*-exclude-user.txt` Zapret.
- **Владение состоянием:** `conflict-backup.json` (системный) и `conflict-user-backup.json` (пользовательский, под `Local\AntigravityDnsUnlockerUserConflictBackup` mutex).
- **Основные сценарии:** Диалог «Устранить…», `--resolve-conflicts`, откат при отключении моста или `--rollback-conflicts`.
- **Уровень зрелости:** Средний (системная часть усилена в 1.2.1, но **транзакционная модель Zapret имеет 6 подтверждённых дефектов `F-002` и пробел прав `F-008`**).
- **Обработка ошибок:** См. каноническую карточку `F-002`: ложный бэкап при ошибке записи, потеря частичного статуса 2 файлов, слепая перезапись пользовательских правок при rollback, отсутствие WAL-интента от краша, отсутствие проверки reparse на родительских папках `zapretDir`/`listsDir`.
- **Известные ограничения:** `ApplyZapretExclusions` всегда выполняется без прав администратора (`F-008`).
- **Тестовое покрытие:** `CONFLICT_RESOLUTION_CS_PASS 100` + `Engine.ConflictResolution` (60) — не покрывают отказ записи, частичный сбой 2 файлов, краш и пользовательские правки.
- **Потенциальные точки отказа:** Порча/удаление пользовательского файла Zapret (`F-002`), LPE-риск при elevated записи без проверки reparse родительских папок (`F-008`), DPI-clipping заголовка `ConflictResolveForm` (`F-017`).
- **Обнаруженные дефекты:** `F-002` (**P0**, затрагивает и `1.2.1`!), `F-008`, `F-017`.
- **Остаточный техдолг:** Разрыв уровня защиты между системным `conflict-backup.json` и пользовательским `conflict-user-backup.json`.

### 2.8. `Doctor`, диагностика и восстановление
- **Назначение:** Послойная диагностика (10 слоёв), отчёт поддержки с редакцией PII и инструкция ручного восстановления.
- **Текущая реализация:** `Doctor.cs`, `DoctorForm.cs` (`DoctorPresentation`), `MainForm.Diagnostics.cs` (`DoctorView`), `SupportReport.cs`, `ReportPreviewForm.cs`, `MainForm.Logs.cs`, `Recovery.cs`.
- **Границы ответственности:** Read-only сбор доказательств, оценка `Ok`/`Warning`/`Fail`/`Skipped`, редакция PII, построение инструкции восстановления.
- **Входные / выходные данные:** `DoctorInput` → `DoctorReport`, редактированный текст отчёта, `Recovery.BuildInstruction`.
- **Зависимости:** `EngineChannel`, `HealthMonitor`, `ConflictResolver`, `LocalPort53`, `Browsers`, `Evidence`.
- **Владение состоянием:** Read-only (хранит в памяти последний `DoctorReport`).
- **Основные сценарии:** `F6` / Логи → Диагностика / Трей → Диагностика / CLI `--doctor`, сборка отчёта, `--recovery-instructions`.
- **Уровень зрелости:** Средний (модель 10 слоёв сильна, но подтверждены серьёзные дефекты достоверности и согласованности).
- **Обработка ошибок:** `F-004` затирает `Fail(DNS_SERVICE_STOPPED)` на `Skipped`; `F-005` оставляет `ALT_HOSTS_ACTIVE` с неверными `Targets` и слепым `Recovery`; `F-010` упускает `DeadIdeOverrides` и `AgDnsLoopbackListeners`.
- **Известные ограничения:** Контракт `Stage01SingleDiagnosticEntryForTest` закрепляет единственную точку входа через `logsPanel` (+ `F6`/трей).
- **Тестовое покрытие:** `RunDoctorTests` (сейчас заблокирован `F-001`).
- **Потенциальные точки отказа:** Скрытие `Dnscache` Fail, пропуск 2 блокирующих конфликтов, ложное утверждение `Recovery` про `hosts`, блокировка всего окна на сборке отчёта (`F-022`), поломка `DoctorView.Arrange()` при ресайзе (`F-022`), потеря исходной вкладки (`F-024`).
- **Обнаруженные дефекты:** `F-004`, `F-005`, `F-009`, `F-010`, `F-011` (пересмотрен), `F-022`, `F-024`.
- **Остаточный техдолг:** Отсутствие обратной связи при копировании результата `Doctor`.

### 2.9. Патчер клиентов Google
- **Назначение:** Clean-room сканирование, валидация, патчинг и откат `Antigravity`, `Antigravity IDE` и `CLI (agy)`.
- **Текущая реализация:** `PatcherSpec.cs`, `PatcherScanner.cs`, `PatcherExecutor.cs`, `PatcherJournal.cs`, `PatcherCli.cs`, `MainForm.Patch.cs`.
- **Границы ответственности:** Изолированный контур `%ProgramData%\AntigravityDnsUnlocker\patcher\` (`patcher-journal.json`, `patcher.lock`, `backups\`, `receipts\`), handle-based защита от reparse (`FILE_FLAG_OPEN_REPARSE_POINT`), `PatcherPendingLatch`.
- **Входные / выходные данные:** Установленные клиенты + правила `PatcherSpec` → `PatchScanResult`, `PatchOperationResult`.
- **Зависимости:** Win32 `CreateFile`, `PatchJournal`, UAC CLI delegation.
- **Владение состоянием:** `patcher-journal.json` (CAS), vault оригиналов, `patcher-pending\`.
- **Основные сценарии:** Скан, предпросмотр, явное применение и восстановление (в т.ч. парных копий `agy.exe`).
- **Уровень зрелости:** Высокий по криптографической/файловой безопасности, 1 серьёзный баг в elevated-пути (`F-003`).
- **Обработка ошибок:** Fail-closed на неизвестных сборках (`NoVerifiedRuleForBuild`), `StaleAfterUpdate`, детект родительского процесса при `TARGET_IN_USE`.
- **Известные ограничения:** При UAC передаётся `--target-path`, отключающий `ShouldSyncAdditionalCopies` → парные копии `agy.exe` расходятся (`F-003`); описания правил в CLI только на RU (`F-021`); нет standalone-флага `--patcher-self-test` (`F-028`).
- **Тестовое покрытие:** `OfflineTests.Patcher.cs` (внутри `--self-test`, заблокировано `F-001`).
- **Потенциальные точки отказа:** Дрейф twin-копий `agy.exe` после UAC (`F-003`), обновления клиентов Google (`R-006`).
- **Обнаруженные дефекты:** `F-003`, `F-021`, `F-028`.
- **Остаточный техдолг:** Минимальный; `PatcherJournal` и нативный ввод-вывод — в зоне **Do-Not-Refactor**.

### 2.10. Автообновление (`UpdateChecker`)
- **Назначение:** Проверка релизов GitHub Releases, валидация целостности (HTTPS allowlist, SHA-256/`digest`, PE32+ x64, `--version`) и атомарная замена EXE с откатом.
- **Текущая реализация:** `UpdateChecker.cs`, `MainForm.Info.cs`.
- **Границы ответственности:** Запрос GitHub API (кэш 24 ч в `settings.json`), скачивание `.zip` или `.exe` (поддерживает оба формата + `SHA256SUMS.txt` и API `digest`), staging в `%LocalAppData%\AntigravityDnsUnlocker\updates\`, `--apply-update`.
- **Входные / выходные данные:** GitHub Releases API JSON + `settings.json` → `UpdateCheckResult`, обновлённый EXE.
- **Зависимости:** `HttpClient`, `AppSettings`, `ElevatedStartup`.
- **Владение состоянием:** Поля кэша в `settings.json`, `updates\stage-*`, `last-update-error.log`.
- **Основные сценарии:** Автопроверка раз в 24 ч, ручная проверка, установка с откатом.
- **Уровень зрелости:** Средний (сильная безопасность валидации, проверенная в историческом Sandbox, но баги кэша, кодов ошибок и рассинхрон с `ElevatedStartup`).
- **Обработка ошибок:** `TARGET_NOT_WRITABLE`, `REPARSE_REJECTED`, `CHECKSUM_TOO_LARGE` проваливаются в «Ошибка ответа GitHub» (`F-009`).
- **Известные ограничения:** `FromCache` теряет поля self-update на 24 ч (`F-006`); обновление portable EXE не уведомляет об устаревании защищённой копии `ElevatedStartup` (`F-013`).
- **Тестовое покрытие:** Юнит-тесты в `OfflineTests.cs`; полный живой цикл `1.2.1 -> 1.2.2` с `ElevatedStartup` — `NOT VERIFIED`.
- **Потенциальные точки отказа:** Потеря кнопки обновления после рестарта (`F-006`), рассинхрон версий с `Program Files` (`F-013`), неверная диагностика локальных ошибок (`F-009`).
- **Обнаруженные дефекты:** `F-006`, `F-009`, `F-013`.
- **Остаточный техдолг:** Неполный кэш в `AppSettings` / `UpdateChecker.FromCache`.

### 2.11. Конфигурация, состояние и автозапуск
- **Назначение:** Хранение `settings.json`, экспорт/импорт (`--config-export`/`--config-import`), обычный (`HKCU\Run\AntigravityDnsUnlocker`) и повышенный (`Antigravity-Gemini DNS Elevated Logon` + защищённая копия в `%ProgramFiles%\Antigravity-Gemini DNS\`) автозапуск.
- **Текущая реализация:** `AppSettings.cs`, `ConfigFile.cs`, `Program.cs` (`AutostartHelper`), `ElevatedStartup.cs`, `StartupProtocol.cs`, `StartupProcess.cs`, `MainForm.Settings.cs`.
- **Границы ответственности:** Durable-запись настроек (`WriteThrough` + `Flush(true)` + mutex), защищённый протокол задачи планировщика (`AG-P0-05`, `CREATOR OWNER` InheritOnly ACL).
- **Входные / выходные данные:** `settings.json`, реестр `Run`, Task Scheduler, `startup\` receipts → состояние автозапуска.
- **Зависимости:** Windows Registry, Task Scheduler, NTFS ACL.
- **Владение состоянием:** `%LocalAppData%\AntigravityDnsUnlocker\settings.json`, `HKCU\...\Run\AntigravityDnsUnlocker`, задача планировщика, `startup\` receipts.
- **Основные сценарии:** Настройка параметров, автозапуск, перенос portable EXE, повышенный автозапуск.
- **Уровень зрелости:** Высокий по криптографической/ACL безопасности протокола, средний по обработке краевых состояний в UI.
- **Обработка ошибок:** При `dual == true` клик по `tgAutostart` удаляет повышенную задачу вместо очистки `Run` (`F-007`); при `STARTUP_OPERATION_UNCONFIRMED` UI показывает неинформативное «Не удалось проверить задачу» без объяснения (`F-023`); `tgNotify` шлёт штатные уведомления вопреки подписи «о сбоях» (`F-019`).
- **Известные ограничения:** Fail-closed `StartupProtocol.Contracts.cs:126` запрещает сброс `Started`-receipt по таймеру (сохраняется!).
- **Тестовое покрытие:** `StartupProtocol.Contracts`, `RegistryStand.Contracts.Tests.ps1`, `OfflineTests.UiV4.cs`.
- **Потенциальные точки отказа:** Случайное удаление Elevated Task при `dual == true` (`F-007`), тупик `STARTUP_OPERATION_UNCONFIRMED` (`F-023`), устаревшая копия в `Program Files` после обновления (`F-013`).
- **Обнаруженные дефекты:** `F-007`, `F-013`, `F-019` (уточнено: `tgNotify`), `F-023`.
- **Остаточный техдолг:** `prevCopy`/`prevDelete`/`autostartRow` завязаны на тесты `MainForm.Seams.Tests.cs` и `t13_ui_v4.ps1` (`F-025`).

### 2.12. Локализация и сообщения (`Lang`, `Messages`)
- **Назначение:** RU/EN словарь UI и таблица 115 кодов исходов (`CodeTable`).
- **Текущая реализация:** `Lang.cs` (908 ключей `Ui` + 114/115 кодов `CodeTable`), `Messages.cs`.
- **Границы ответственности:** Перевод строк UI, диагностических сообщений и подсказок.
- **Входные / выходные данные:** Ключ/код → RU или EN строка.
- **Зависимости:** Нет внешних зависимостей.
- **Владение состоянием:** Флаг `L.En`.
- **Основные сценарии:** Переключение языка, вывод ошибок и отчётов.
- **Уровень зрелости:** Средний (`CodeTable` переведена полностью, но есть 7 утечек кириллицы, устаревшие ссылки и отсутствие автотеста).
- **Обработка ошибок:** При отсутствии ключа `L.T` молча возвращает русскую строку.
- **Известные ограничения:** Вкладка «Замер» в EN называется `"Test"` (`Lang.cs:136`) — по решению владельца **не переименовывать** саму вкладку, а выровнять противоречащие тексты сообщений.
- **Тестовое покрытие:** `RunScopeLangTests` (заблокирован `F-001`), `t11_google_lang.ps1` — не ловят отсутствующие `L.T`/`L.F` ключи.
- **Потенциальные точки отказа:** Кириллица в EN UI/отчётах/каталоге/CLI (`F-009`, `F-021`), устаревшие подсказки в `Messages.cs` (`F-016`).
- **Обнаруженные дефекты:** `F-009`, `F-016`, `F-021`, `F-028`.
- **Остаточный техдолг:** Отсутствие статического/unit автотеста полноты ключей `Lang.cs`.

### 2.13. Политики, сценарии и ассистированный контур
- **Назначение:** Компилятор политик, классификация сетевых сценариев, `AssistedCoordinator` и подписанный каталог.
- **Текущая реализация:** `PolicyCompiler.cs`, `PolicyContracts.cs`, `Assisted*.cs`, `ScenarioProbes.cs`, `ScenarioDns.cs`, `SignedCatalog.cs`, `RuntimeCatalog.cs`.
- **Границы ответственности:** Детерминированная оценка сетевых условий и opt-in CLI; стабильное ядро и задел на `1.3.0`.
- **Входные / выходные данные:** Снимки DNS/маршрута/каталога → вердикты и JSON CLI.
- **Зависимости:** `AddressPolicy`, `AnswerSanity`, `Wire`, ECDSA P-256.
- **Владение состоянием:** Подписанное хранилище каталога (при явном CLI), anti-rollback счётчик.
- **Основные сценарии:** Валидация маршрута, `--assisted-*`, `--scenario-probe-*`, `--catalog-local-*`.
- **Уровень зрелости:** **Высокий (Do-Not-Refactor).**
- **Обработка ошибок:** Строго fail-closed.
- **Известные ограничения:** Не экспонируются в GUI в `1.2.x` (`F-030`).
- **Тестовое покрытие:** **879** контрактных проверок (`POLICY` 324, `ASSISTED` 303, `SCENARIO` 190, `CATALOG` 62).
- **Потенциальные точки отказа:** Преждевременное расширение в `1.2.2`.
- **Обнаруженные дефекты:** `F-030` (инвентаризация), `F-020` (пробел в `--help`).
- **Остаточный техдолг:** Отсутствует.

### 2.14. Build pipeline, CI/CD и тестовая инфраструктура
- **Назначение:** Детерминированная сборка portable EXE (`19.3 МБ`), упаковка ZIP/SHA-256/source ZIP, гейты `FAST`/`STANDARD`/`RELEASE` и изоляция `#if TESTS`.
- **Текущая реализация:** `Build.ps1`, `Package.ps1`, `test.ps1`, `verify.ps1`, `package-source.ps1`, `Write-SourceManifest.ps1`, `.github/workflows/build.yml`, `Broker*.cs`, `OfflineTests*.cs`, `UiSurfaceCheck*.cs`.
- **Границы ответственности:** Разделение Release и TestStand (`#if TESTS`), `NO_TEST_STAND`, `EMPTYDIR`, `SourceManifest`, CI.
- **Входные / выходные данные:** `src/` + `global.json` → EXE/ZIP/SHA-256 + логи `src/.work/logs/`.
- **Зависимости:** `.NET 10 SDK`, Windows PowerShell 5.1, GitHub Actions.
- **Владение состоянием:** Временные артефакты строго в `src/.work/`.
- **Основные сценарии:** Локальные и CI-прогоны, релизная упаковка.
- **Уровень зрелости:** Высокий по архитектуре изоляции, но **заблокирован `F-001`** и рассинхронизирован с GitHub (`F-027`).
- **Обработка ошибок:** Стоп на первом провале гейта.
- **Известные ограничения:** `Prepare-NativeCampaign.ps1` требует QEMU/OVMF/Windows ISO; `.github/workflows/build.yml:2,58` ошибочно упоминает `empty-dir` в `STANDARD`.
- **Тестовое покрытие:** `SourceManifest.Tests.ps1`, `FreezeCleanup.Tests.ps1`, `Tooling.Tests.ps1`, `GateEvidence*.Tests.ps1`, `BROKER_CONTRACT_PASS 61`.
- **Потенциальные точки отказа:** Провал CI на `F-001`, отсутствие автотеста локализации и standalone `--patcher-self-test`, расхождение `v1.2.1` на GitHub.
- **Обнаруженные дефекты:** `F-001` (**P0**), `F-027`, `F-028`.
- **Остаточный техдолг:** Устаревший комментарий в `.github/workflows/build.yml`.

---

## 3. Завершённые подсистемы и ядро Do-Not-Refactor

**В рамках `1.2.2` запрещён рефакторинг следующих 9 защищённых областей** (допускаются только минимальные точечные исправления строго по утверждённым `EDD-xx`):

| # | Защищённая область | Файлы | Инвариант защиты |
|---|---|---|---|
| 1 | **Ядро сетевого движка и ownership** | `Engine.ps1`, `EmergencyRestore.ps1`, `src/OWNERSHIP.md` | 751 тест (`INV-01`..`INV-12`, `JC-1`). В `1.2.2` — только зарегистрированные точечные изменения: наблюдение `ALT_HOSTS_ACTIVE`, атомарная запись hosts, ownership/readback NRPT/hosts/Firewall по `EDD-02` / `IMP-06` и защищённая делегация Zapret по `EDD-01` / `IMP-03/05`, без рефакторинга ядра. |
| 2 | **Изоляция процессов и IPC** | `NetworkLifetime.cs`, `EngineChannel.cs` | Стабильный Job Object и одноканальный IPC. |
| 3 | **Целостность встроенных скриптов** | `ScriptStore.cs` | SHA-256 перед каждым запуском, ACL/reparse, `CheckRunningImage`. |
| 4 | **Протокол повышенного старта** | `ElevatedStartup.cs`, `StartupProtocol.cs` | `AG-P0-05`, `CREATOR OWNER` InheritOnly ACL, fail-closed `StartupProtocol.Contracts.cs:126`. |
| 5 | **Журнал и нативный ввод-вывод патчера** | `PatcherJournal.cs`, `PatcherPendingLatch` | Handle-based `FILE_FLAG_OPEN_REPARSE_POINT`, CAS-журнал и vault ACL. |
| 6 | **Движок доверия, политик и замера** | `ConnectionTrust.cs`, `PolicyCompiler.cs`, `SignedCatalog.cs`, `AnswerSanity.cs`, `AddressPolicy.cs`, **`Benchmark.cs`** | 879 контрактных проверок + подтверждённая корректность метрик/ранжирования `Benchmark.cs`. |
| 7 | **Визуальный слой и замороженные вкладки** | `UiKit.cs` (`Theme`, `Segoe UI`), `Branding.cs`, композиция «Моста», «Замера» и сценарий выхода трея | Утверждённый Visual Design Freeze + `MainForm.Precision.Seams.Tests.cs`. |
| 8 | **Граница Release vs TestStand** | `AntigravityGeminiDns.csproj:66-72`, `Broker*.cs` | Чистое исключение `#if TESTS` и `Broker*` (`NO_TEST_STAND`, `BROKER_NOT_IN_RELEASE`). |
| 9 | **Символы с внешними тестовыми зависимостями** | `F-025` (`checkDnsBtn`, `prevDelete`, `Custom` и др.) | Завязаны на `MainForm.Seams.Tests.cs`, `MainForm.Precision.Seams.Tests.cs`, `t13_ui_v4.ps1`, `t8_release_1_6.ps1` — не удалять в `1.2.2`. |

---


<a id="quality-audit"></a>
## 4. Итоговая проверка QG-01–QG-22

В столбце AS-IS указано доказательство текущего состояния. Приёмка принадлежит [матрице VS](ROADMAP_AND_ACCEPTANCE.md#3-сценарии-vs-01vs-24).

| ID | AS-IS и доказательство | Приёмка |
|---|---|---|
| `QG-01` | Freeze зафиксирован, UI подтверждался историческими скриншотами. Нативно текущий дизайн не перепроверялся. | VS-17, RB-04 |
| `QG-02` | FAIL на историческом text-fit, подтверждённые source-несоответствия F-001/017/022/026. | VS-01/17 |
| `QG-03` | PARTIAL, существующий вход Doctor сохранён, F-024 меняет вкладку. | VS-10 |
| `QG-04` | NOT VERIFIED текущий запуск в чистом профиле. Условия capability присутствуют в WindowsCapabilities. | VS-04/21 |
| `QG-05` | PARTIAL, ALT evidence и recovery имеют разрывы F-005/022 и R-001/R-002. | VS-05/06/11/15/21 |
| `QG-06` | PARTIAL, logic coverage/rank сохраняются, Running/keyboard дефекты F-014/018. | VS-07/19 |
| `QG-07` | FAIL, branch twin-sync теряется под UAC F-003, локализация F-021. | VS-08/18/22 |
| `QG-08` | FAIL, неверная цель снятия dual и неточная семантика настроек F-007/013/019/023. | VS-13/16/19 |
| `QG-09` | PARTIAL, cache и ошибки обновления F-006/009. | VS-09 |
| `QG-10` | PARTIAL, лог ALT F-015. Explorer restart отложен; меню и сценарий выхода закреплены. | VS-12 |
| `QG-11` | FAIL, provenance/пропуски/локали/отчёт F-004/005/009/010/011/022/024. | VS-05/10/11/17 |
| `QG-12` | PARTIAL, исходы Ownership Doc PASS 6, сообщения F-009/016/019/023 требуют исправления. | VS-09/13/18/19 |
| `QG-13` | PARTIAL, pending rows, keyboard и report Busy F-014/018/022/024. | VS-07/10/11/19 |
| `QG-14` | PARTIAL, GUI IPC/автозапуск F-007/012/015/023, native NOT VERIFIED. | VS-12/13/21/22 |
| `QG-15` | PARTIAL, ALT state и partial Patcher F-003/005. | VS-05/08/15/22 |
| `QG-16` | FAIL, Zapret F-002/008 и подтверждённые hosts/NRPT/Firewall ownership разрывы. Engine tripwire PASS только для существующих фикстур. | VS-02/14/15/21 |
| `QG-17` | FAIL, cache/status/stale elevated copy F-006/009/013; SHA/PE guards сохраняются. | VS-09/16/22 |
| `QG-18` | Размер исторического EXE подтверждён API, текущая производительность NOT VERIFIED; источник stale subscriptions F-026. | VS-20 |
| `QG-19` | FAIL, подтверждены семь пропусков и зазор CLI/каталога F-009/016/020/021. | VS-18 |
| `QG-20` | PARTIAL, границы стенда видны в csproj, очистка F-025 отложена, F-026 в scope. | VS-03/17/20 |
| `QG-21` | FAIL, публичная витрина/поставка и CLI F-020/027 требуют выверки. | VS-18/24 |
| `QG-22` | NO-GO, исходная трассировка и текущий полный release gate отсутствуют. | RB-01–RB-09 |

## 5. Documentation Change Summary

| Документ | Итог |
|---|---|
| AUDIT_AND_BASELINE.md | Вердикты, текущие квитанции, публичный provenance, допуски и QG; сохранена историческая карта подсистем. |
| FINDINGS_AND_RISKS.md | 30 dispositions с evidence, 18 рисков, разрывы ownership и трассировка карточек. |
| DESIGN_AND_SPEC.md | Frozen scope, 7 EDD, действующие решения ADR/DEC/REJ/OVR и границы Windows/ownership. |
| ROADMAP_AND_ACCEPTANCE.md | 15 самостоятельных карточек, L1–L6, 24 VS, 9 RB, упаковка и отложенные задачи. |
| INDEX.md, PRODUCT_QUALITY_GUIDELINES.md | Каноническая навигация, фактические ID и замороженная очередь. |
| BUILD.md, TESTING.md | Разведены фактические инструменты и будущий release gate, уточнены test isolation/receipt и no-publish режим. |
