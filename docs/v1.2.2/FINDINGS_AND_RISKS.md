# AGDNS 1.2.2 — Итоговый реестр findings и рисков

[Индекс](../INDEX.md) · [Аудит](AUDIT_AND_BASELINE.md#final-verdict) · [Спецификация](DESIGN_AND_SPEC.md#frozen-scope) · [Blueprint и приёмка](ROADMAP_AND_ACCEPTANCE.md#implementation-blueprint)

<a id="final-findings"></a>
## 1. Findings Register

**27 MUST FIX IN 1.2.2 + 1 CONSOLIDATED FROM CANCELLED 1.2.3 (`F-029`)**, **2 DEFERRED TO 1.3.0** (`F-025`, `F-030`). По решению владельца (Priority Override от 7 декабря 2026 года) задачи надёжности ранее планировавшейся `1.2.3` объединены с `1.2.2`, а отдельная `1.2.3` отменена. Актуальная сводка реализации и верификации — в [CONSOLIDATION_1.2.2_REPORT.md](CONSOLIDATION_1.2.2_REPORT.md). Номера строк ниже относятся к историческому baseline-срезу, зафиксированному в [аудите](AUDIT_AND_BASELINE.md#baseline-receipt).

<a id="f-001"></a>
### F-001 — SELF_TEST и прежняя геометрия

**MUST FIX IN 1.2.2.** `OfflineTests.cs:392–425,1763–1767` проверяет синтетические 16/9 pt и 332×50. Фактические controls в `MainForm.Main.cs:109,146–149,175–178` и `MainForm.Service.cs:89–147` используют другие размеры/режимы. Исторический локальный FAIL text-fit блокирует все последующие сьюты; текущий source подтверждает ветвь, текущий FAST не запускался.

Приёмка — VS-01. Реализация — [IMP-02](ROADMAP_AND_ACCEPTANCE.md#imp-02).

<a id="f-002"></a>
### F-002 — Zapret, частичная запись и небезопасный rollback

**MUST FIX IN 1.2.2.** `ConflictResolver.cs:1042–1080,1199–1280,1334–1349`: фиксирует backup до удачной записи, сохраняет итог после двух операций, восстанавливает без сверки содержимого, ограничивает path check конечным объектом. Полный F-002 остаётся в 1.2.2 по REJ-008.

Приёмка — VS-02, 14. Реализация — [IMP-03](ROADMAP_AND_ACCEPTANCE.md#imp-03).

<a id="f-003"></a>
### F-003 — Утрата twin-sync при UAC

**MUST FIX IN 1.2.2.** `PatcherExecutor.cs:190,231,490–549`, `PatcherCli.cs:228–283`: `--target-path` отключает общий sync; ошибка второй копии может оставить `Success`. Нужны привязка к исходному профилю, повторная верификация и раздельный итог.

Приёмка — VS-03, 08, 22. Реализация — [IMP-04](ROADMAP_AND_ACCEPTANCE.md#imp-04).

<a id="f-004"></a>
### F-004 — Doctor затирает наблюдение SCM

**MUST FIX IN 1.2.2.** `Doctor.cs:139–142,206–216,387,445–450`: Unknown Engine затирает Fail. `ConflictResolver.cs:1396–1409` сворачивает error в false, поэтому диагноз требует отдельного SCM provenance и tri-state.

Приёмка — VS-10. Реализация — [IMP-07](ROADMAP_AND_ACCEPTANCE.md#imp-07).

<a id="f-005"></a>
### F-005 — ALT hosts и достоверное восстановление

**MUST FIX IN 1.2.2.** `Engine.ps1:798–850` выводит флаг из journal и наличия начального маркера hosts, без сверки полного блока; ветка проверки resolver работает только при Active. Возвращает `Servers` и `AltHostsTargets`. `Health.cs:147–195`, `Doctor.cs:288–308`, `Recovery.cs:148–186`, `MainForm.Health.cs:49`, `MainForm.Main.cs:616–632` подтверждают сквозной разрыв. Удалять только принадлежащее, отличать missing/drift/unknown и проверять живой TLS.

Приёмка — VS-05, 06, 15, 21. Реализация — [IMP-06](ROADMAP_AND_ACCEPTANCE.md#imp-06).

<a id="f-006"></a>
### F-006 — Кэш self-update неполный

**MUST FIX IN 1.2.2.** `UpdateChecker.cs:40,165–194`, `MainForm.Info.cs:148,172–174,327`: не восстанавливает достаточные данные asset, исчезает действие установки. Проверить холодный/тёплый и legacy cache.

Приёмка — VS-09, 16. Реализация — [IMP-08](ROADMAP_AND_ACCEPTANCE.md#imp-08).

<a id="f-007"></a>
### F-007 — Dual автозапуск удаляет не ту запись

**MUST FIX IN 1.2.2.** `MainForm.Settings.cs:163–175,328–337`: выбирается elevated Task; существующий UI также группирует Stale. Удалять собственный Run только после подтверждения On/ownership.

Приёмка — VS-13, 22. Реализация — [IMP-09](ROADMAP_AND_ACCEPTANCE.md#imp-09).

<a id="f-008"></a>
### F-008 — Zapret в защищённом каталоге

**MUST FIX IN 1.2.2.** `ConflictResolver.cs:788–805,1042–1080,1199–1209`: пользовательский контур пытается писать и выдаёт ошибку; путь найденного процесса не подтверждает право elevated записи. Делегирование только через защищённую операцию.

Приёмка — VS-02, 14, 21. Реализация — [IMP-05](ROADMAP_AND_ACCEPTANCE.md#imp-05).

<a id="f-009"></a>
### F-009 — Семь ключей EN и три локальные ошибки updater

**MUST FIX IN 1.2.2.** Статический анализ `Lang.cs`, `Doctor.cs:129,137`, `SupportReport.cs:270,273,282`; `MainForm.Info.cs:304–311,354–367` маппит `TARGET_NOT_WRITABLE`, `REPARSE_REJECTED`, `CHECKSUM_TOO_LARGE` на общий сбой GitHub. Подробный перечень ниже.

Приёмка — VS-09, 18. Реализация — [IMP-08](ROADMAP_AND_ACCEPTANCE.md#imp-08), [IMP-13](ROADMAP_AND_ACCEPTANCE.md#imp-13).

<a id="f-010"></a>
### F-010 — Два подтверждённых scanner issue пропускаются Doctor

**MUST FIX IN 1.2.2.** `ConflictResolver.cs:291–301,420–431`, `Doctor.cs:440–450`: конфликтам `ag-unlocker-loopback` и `proxy-ide-override` не хватает прямой оценки; heuristic и отсутствие наблюдения требуют отдельно Unknown.

Приёмка — VS-10. Реализация — [IMP-07](ROADMAP_AND_ACCEPTANCE.md#imp-07).

<a id="f-011"></a>
### F-011 — Копирование в DoctorView без feedback

**MUST FIX IN 1.2.2.** `MainForm.Diagnostics.cs:52–56` игнорирует результат; существующий пример `MainForm.Logs.cs:55`. Меняется реакция текущей кнопки только при успешном clipboard.

Приёмка — VS-10. Реализация — [IMP-07](ROADMAP_AND_ACCEPTANCE.md#imp-07).

<a id="f-012"></a>
### F-012 — GUI Single Instance по пути и версии

**MUST FIX IN 1.2.2.** `Program.cs:1343–1357`: два пути/версии образуют разные имена, отказ IPC приводит к тихому выходу. DACL/MIC/UIPI и переход с прежнего контракта требуют нативного прогона.

Приёмка — VS-13, 22. Реализация — [IMP-09](ROADMAP_AND_ACCEPTANCE.md#imp-09).

<a id="f-013"></a>
### F-013 — Stale protected copy после обновления

**MUST FIX IN 1.2.2.** `ElevatedStartup.cs:130–135` вычисляет Stale, `MainForm.Settings.cs:282–296` показывает его в Settings; нет отдельного однократного сигнала при смене portable версии. Только существующий подтверждаемый маршрут обновления копии.

Приёмка — VS-16, 22. Реализация — [IMP-08](ROADMAP_AND_ACCEPTANCE.md#imp-08).

<a id="f-014"></a>
### F-014 — Running остаётся при ошибке замера

**MUST FIX IN 1.2.2.** `MainForm.Benchmark.cs:114–150`: нормализация только на ApplyBenchResults, catch логирует. Сбросить строки/таймер и отвергать поздний callback.

Приёмка — VS-07. Реализация — [IMP-11](ROADMAP_AND_ACCEPTANCE.md#imp-11).

<a id="f-015"></a>
### F-015 — Трей-лог выхода игнорирует ALT hosts

**MUST FIX IN 1.2.2.** `MainForm.Lifetime.cs:21–25`: лог только при `needsRestore`. DEC-013 оставляет порядок прежним; сценарий закрытия прежний по REJ-005.

Приёмка — VS-12. Реализация — [IMP-10](ROADMAP_AND_ACCEPTANCE.md#imp-10).

<a id="f-016"></a>
### F-016 — Устаревшие указания и имя Test

**MUST FIX IN 1.2.2.** `Messages.cs:29,87,109,115,123,128,133,137`, `Lang.cs:136,774,830,841,861,884`. Сверить только достижимые действия, сохранить коды/названия.

Приёмка — VS-18. Реализация — [IMP-13](ROADMAP_AND_ACCEPTANCE.md#imp-13).

<a id="f-017"></a>
### F-017 — Недостаточная адаптивность ConflictResolveForm

**MUST FIX IN 1.2.2.** `ConflictResolveForm.cs:47–58,94–105`: фиксированная высота и неполное измерение ссылок. Причина подтверждена исходником, фактическое обрезание на конкретном DPI требует измерения.

Приёмка — VS-17. Реализация — [IMP-12](ROADMAP_AND_ACCEPTANCE.md#imp-12).

<a id="f-018"></a>
### F-018 — Клавиатура не достигает резервного пула

**MUST FIX IN 1.2.2.** `UiKit.Benchmark.cs:50–62,114,195`, `UiKit.ProfileSelect.cs:196–224,277`: mouse sentinel и keyboard профильный индекс расходятся. Проверить Enter/Space и фокус после раскрытия.

Приёмка — VS-19. Реализация — [IMP-11](ROADMAP_AND_ACCEPTANCE.md#imp-11).

<a id="f-019"></a>
### F-019 — tgNotify уведомляет об успехе

**MUST FIX IN 1.2.2.** `MainForm.Settings.cs:42` задаёт семантику сбоев, `MainForm.Main.cs:661` уведомляет об успехе; failure calls `MainForm.Health.cs:94,139` сохранить.

Приёмка — VS-19. Реализация — [IMP-10](ROADMAP_AND_ACCEPTANCE.md#imp-10).

<a id="f-020"></a>
### F-020 — CLI справка и Test stand расходятся

**MUST FIX IN 1.2.2.** `Program.cs:939–945,1019–1026,1145`: RU-only help, тестовая команда есть в dispatch и отсутствует в Release reject list. `--patcher-self-test` пока требует реализации.

Приёмка — VS-03, 18. Реализация — [IMP-13](ROADMAP_AND_ACCEPTANCE.md#imp-13).

<a id="f-021"></a>
### F-021 — EN-представление каталога и patch rules

**MUST FIX IN 1.2.2.** `profiles.json`, `Catalog.cs:90`, `MainForm.Benchmark.cs:72`, `PatcherSpec.cs:310–356`, `MainForm.Patch.cs:504`; строгий парсер `PatcherCli.cs:52–106` сейчас не принимает `--en`. Перевести пользовательское представление, сохраняя ID и правила.

Приёмка — VS-18. Реализация — [IMP-13](ROADMAP_AND_ACCEPTANCE.md#imp-13).

<a id="f-022"></a>
### F-022 — Глобальный Busy отчёта и раскрытая диагностика

**MUST FIX IN 1.2.2.** `MainForm.Logs.cs:223–252`: `SetBusy` меняет bridge state; финальная проверка контекста предшествует ещё одному await. `MainForm.Diagnostics.cs:70–84,127–145` пересчитывает не всю высоту. Сохранить PII, cancel и reflow.

Приёмка — VS-11, 17. Реализация — [IMP-07](ROADMAP_AND_ACCEPTANCE.md#imp-07).

<a id="f-023"></a>
### F-023 — Неподтверждённый автозапуск не объяснён

**MUST FIX IN 1.2.2.** `ElevatedStartup.cs:287–288` возвращает строковый код; `MainForm.Settings.cs:269,280–290` теряет точную причину. Reconciliation по terminal receipt, без таймера.

Приёмка — VS-13. Реализация — [IMP-09](ROADMAP_AND_ACCEPTANCE.md#imp-09).

<a id="f-024"></a>
### F-024 — Doctor лишает пользователя исходной вкладки

**MUST FIX IN 1.2.2.** `MainForm.Service.cs:349–369`, `MainForm.Diagnostics.cs:9–23`: выбор TabBench без восстановления. Оверлей над исходной или предсказуемое восстановление по всем путям.

Приёмка — VS-10. Реализация — [IMP-07](ROADMAP_AND_ACCEPTANCE.md#imp-07).

<a id="f-025"></a>
### F-025 — Удаление скрытых символов повредит зависимости

**DEFERRED TO 1.3.0.** `MainForm.Seams.Tests.cs:150–154,291`, `MainForm.Precision.Seams.Tests.cs:36–40`, `MainForm.Benchmark.cs:72` и t8/t13. Удаление в 1.2.2 не требуется.

Приёмка — VS-07, 17.

<a id="f-026"></a>
### F-026 — Устаревшие watcher subscriptions и масштаб RowKit

**MUST FIX IN 1.2.2.** `UiKit.Actions.cs:379,474–510,604–613`: отписка от внешних владельцев и reattach, передача `scale:k`. Долговременная утечка памяти не измерена.

Приёмка — VS-17, 20. Реализация — [IMP-12](ROADMAP_AND_ACCEPTANCE.md#imp-12).

<a id="f-027"></a>
### F-027 — Git provenance и комплект поставки

**MUST FIX IN 1.2.2.** Публичный tag `v1.2.1` содержит проект 1.2.0, один custom EXE; локальное дерево имеет отдельный корень. `Package.ps1:21–47`, `package-source.ps1:39–51`, `build.yml:42–49,66–101` не связывают оба ZIP одним manifest и точным CI allowlist. Исправление перспективное, с отдельным Git-допуском DEC-011.

Приёмка — VS-24. Реализация — [IMP-01](ROADMAP_AND_ACCEPTANCE.md#imp-01), [IMP-15](ROADMAP_AND_ACCEPTANCE.md#imp-15).

<a id="f-028"></a>
### F-028 — Пробелы гейтов и нативных квитанций

**MUST FIX IN 1.2.2.** `test.ps1:57–60,89,205–207` чистит существующий пустой test key в finally после отказа preflight. Нет полного PASS SELF_TEST и проверок текущего нативного кандидата; `verify.ps1` exact-source receipt и расширенный release CLI reject должны быть обязательными.

Приёмка — VS-01, 03, 21–24. Реализация — [IMP-14](ROADMAP_AND_ACCEPTANCE.md#imp-14), [IMP-15](ROADMAP_AND_ACCEPTANCE.md#imp-15).

<a id="f-029"></a>
### F-029 — Переаттестация DNS-профилей и пользовательские DoH-профили

**INTEGRATED INTO 1.2.2 (PRIORITY OVERRIDE — бывшая 1.2.3 отменена).** Выполнена живая read-only переаттестация всех 22 профилей `profiles.json` (`2026-12-07T13:20:32Z`: 1 `FULL_CLEAN`, 2 `CLEAN_SPLIT_WWW`, 3 `ANTIBOT_OR_HTTP_ERR`, 5 `PARTIAL_DOMAINS`, 11 `UNREACHABLE`) и реализована независимость пользователя от нестабильного бесплатного каталога: постоянные пользовательские DoH-профили (`CustomProfiles.cs`, `CustomProfilesForm.cs`, `custom-profiles.json`, CLI `--custom-profile-*`) + многослойная диагностика L1–L5 с понижением `/sorry` и HTTP 429 в рейтинге замера. Подробности — в [CONSOLIDATION_1.2.2_REPORT.md](CONSOLIDATION_1.2.2_REPORT.md).

Приёмка — VS-18, 23, `OfflineTests.Consolidation122.cs`.

<a id="f-030"></a>
### F-030 — Инвентаризация policy/catalog modules

**DEFERRED TO 1.3.0.** `AntigravityGeminiDns.csproj:68–72` исключает test stand/broker, `MainForm.Assisted.cs:11–13` показывает живого потребителя. Контроль чистоты сборки остаётся в RC, исследование модулей отложено.

Приёмка — VS-03.

### Опорные детали для реализации

- F-002: **2A** отказ записи оставляет неподтверждённый backup, **2B** отказ второго файла скрывает частичное применение, **2C** rollback теряет чужие правки, **2D** между записью и durable journal остаётся crash window, **2E** проверка пути не покрывает родительские объекты и последовательность открытия, **2F** повторный Apply опирается на устаревший preimage. Контракты проверок — [EDD-01](DESIGN_AND_SPEC.md#edd-01).
- F-009: «Zapret без исключений DoH/HTTPS», «Активен запасной режим hosts (NRPT не используется)», «Блокировка Windows Firewall», «Неработающий локальный прокси», «Конфликты hosts:», «Конфликты NRPT:», «скрыты».
- F-029: metadata fields не являются наблюдением доступности. В 1.2.2 сверяются количество, парсинг и языковые поля перед RC. Изменения состава и маркировки требуют полевого evidence.

<a id="ownership-evidence"></a>
## 2. Подтверждённые разрывы границы ownership

- **Hosts** (`F-005`, R-001/R-002). `Engine.ps1:1161–1225` после отказа атомарной замены переходит к in-place write с truncate и теряет scratch backup при недоказанной компенсации. `1241–1250` удаляет всю секцию по маркерам. `1894–1900` может завершить rollback с orphan hosts; `2042–2058` скрывает ошибку очистки. Отказ атомарной записи, отсутствие точного journal и сторонние записи входят в IMP-06.
- **NRPT** (R-001/R-002). `Engine.ps1:182–187,710–716,1412,1691,2060–2066`: marker-only stale cleanup не доказывает fingerprint согласно `src/OWNERSHIP.md:13`. Journal-based CAS path уже существует; защитить текущую automatic cleanup, старые неизвестные объекты сохранить.
- **Firewall** (R-001/R-002). `Engine.ps1:1394–1399,1823–1826,2020–2023`: предварительная замена и rollback по совпадению имени могут затронуть одноимённый/независимо изменённый объект. Проверять владение перед записью и readback перед receipt, сохранять legacy authority. Штатные DoH drift refusal и NRPT namespace ownership сохраняются.
- **Границы подтверждения.** Текущий Engine receipt подтверждает существующие tripwire/JC-1 и фикстуры, включая DoH drift, чужие NRPT правила, FakeIP и блокирующий Firewall. Он не подтверждает физический power loss, native DACL/UAC, VPN/TUN или перечисленные ещё не реализованные контракты.

## 3. Проверенные гипотезы и существующие контракты

| Утверждение | Состояние и источник |
|---|---|
| CodeTable фундаментально не локализован | Ветвь перевода присутствует: `Messages.cs:165`, `Lang.cs:778–895`. Дефекты отдельных EN-ключей/текстов описаны в F-009/F-016. |
| Чистый system DNS probe доказывает hosts | `Network.cs`, `Engine.ps1`: флаги обходят hosts и кэш; для ALT нужен особый фактический evidence. |
| Benchmark ranking требуется перепроектировать | `Benchmark.cs:113–232,459–477`: существующие coverage/Rank/TLS guard сохраняются, F-014 касается lifecycle UI. |
| Одиночный EXE GitHub всегда исключает self-update | `UpdateChecker.cs:223,234` поддерживает raw EXE + API digest; наличие digest не заменяет проверку воспроизводимости. |
| Timeout сам по себе должен очистить Started | `StartupProtocol.Contracts.cs:126`: это намеренный fail-closed контракт, REJ-003. |
| Порядок меню трея или ReportPreviewForm — доказанный функциональный дефект | Контракт выхода и текущие действия сохраняются. DEC-013/REJ-007. |

## 4. Branch-level Pre-mortem R-001–R-018

Риски ниже отражают возможные отказы. Точные наблюдённые дефекты перечислены в Findings и §2. Строка риска закрывается доказательством назначенного уровня, а полевая часть может остаться открытой до 1.2.3.

| ID | Риск | Решение и ожидаемая квитанция |
|---|---|---|
| `R-001` | Повреждение конфигурации | WAL Zapret + fail-closed hosts atomic, ownership и readback в IMP-03/06; VS-02/15/21. Расширенный power-loss campaign в 1.2.3. |
| `R-002` | Потеря чужих правок при восстановлении | Legacy/ambiguous остаются intact; расхождение описано в §2. VS-02/14/15/21 с before/after. |
| `R-003` | Ложное зелёное после смены сети | Смена route/block snapshot инвалидирует прежний health; VS-05/06/23. Расширить sleep/hibernate в 1.2.3. |
| `R-004` | Расхождение GUI/CLI/tray | Один сессионный GUI нового контракта, headless отдельно, корректный лог и reject list; VS-03/12/13/22. |
| `R-005` | VPN/TUN/FakeIP/GPO и внешний перехват | Сканер и проверенные конфликты, fail-closed, защищённый Zapret в 1.2.2; полная матрица 1.2.3. VS-10/14/21/23. |
| `R-006` | Новые Google client сборки | Сохраняются rule verification, StaleAfterUpdate, vault и отказ неизвестному варианту; VS-08/22. Live обновлённые клиенты 1.2.3. |
| `R-007` | Деградация провайдеров | F-029 статическое ревью и живой ограниченный контекст. Полевая переаттестация в 1.2.3; VS-18/23. |
| `R-008` | Self-update и elevated copy | Кэш и причины ошибок, stale copy, штатное подтверждение и доказанный откат VS-09/16/22. Расширенный E2E в 1.2.3. |
| `R-009` | Производительность/handles | Размер, воспроизводимый замер, UI_STRESS и cleanup watcher VS-17/20. Soak в 1.2.3. |
| `R-010` | Краевые незавершённые состояния | Dual Run ownership, unconfirmed receipt, отмена/ошибка отчёта и замера VS-07/11/13. |
| `R-011` | DPI/локализация | Реальная геометрия, обе локали, 5 DPI и полнота ключей VS-01/17/18. |
| `R-012` | Дрейф Win10/Win11 API | Win11 минимальный обязательный L5; Win10 отдельно NOT VERIFIED при отсутствии запуска, расширенная матрица 1.2.3. VS-21/22. |
| `R-013` | Разрастание и утрата контрактов | Сохранить F-025, Freeze и old seams; VS-07/10/17/19; RB-04. |
| `R-014` | Документационный дрейф | Канонический индекс, связи с CLI и inventory; VS-18/24, RB-07. |
| `R-015` | Подмена native моками | Раздельные L1–L6. Хеш и системные квитанции VS-21/22/23, RB-08. |
| `R-016` | Supply chain, MIT/notices и локальные артефакты | Allowlisted transfers, стабильный SemVer, SHA двух ZIP, reproducible EXE, license and no donors/PDB; VS-03/24, RB-06. |
| `R-017` | Ошибки привилегированных операций | Сохранить trust boundary, anchors/ownership, проверять DACL/MIC independently. VS-02/08/13/14/21/22 обязательны. |
| `R-018` | Повторный разрыв истории и публикации | Допуск DEC-011 и release asset/tag SHA. VS-24, RB-06/09. |

<a id="stabilization-pass-findings"></a>
## 5. Находки стабилизационного прохода (6–7 декабря 2026 года)

- **DNS / Google `/sorry` (`IP A ≠ IP B`) и аудит каталога (внешние и внутренние причины):**
  - Эмпирическая read-only проверка всех 22 профилей `profiles.json` (6 декабря 2026 года) показала, что 9 из 11 живых профилей проксируют `gemini.google.com` через SNI-посредник, но возвращают прямые IP Google (`142.251.x.x`) для `www.google.com` (только `dns.dagami.ru` и `ad.dagami.ru` возвращают единый IP для обоих хостов; `dns.zapret.moe` возвращает `SERVFAIL` для `www.google.com`).
  - На `dns.wlrus.cfd` (`191.217.212.117`, та же подсеть `/20`, что и в скриншоте пользователя `191.217.214.247`) `HEAD https://gemini.google.com/` возвращал `HTTP 204`, тогда как `GET https://gemini.google.com/` немедленно выдавал `302 Found → https://www.google.com/sorry/index?continue=https://gemini.google.com/&q=...`. При переходе браузера на `www.google.com/sorry/index` с прямого IP пользователя/VPN (или другого IP) Google фиксирует несовпадение IP (`A ≠ B`) и блокирует страницу без возможности пройти CAPTCHA.
  - Внутренние дефекты AGDNS устранены: `Program.Tls` детектирует `3xx → /sorry` (`TLS_OK_HTTP_302_ANTIBOT`, включая header-only `GET` при `HEAD 204/405` для `gemini.google.com`), `FirstTls` предпочитает чистый IP пула, `Doctor` выводит предупреждение и объяснение `/sorry`, а фоновый опрос 22 профилей сокращён (резерв и закрытый список не зондируются по таймеру/Alt-Tab). Внешняя причина (общие IP-адреса бесплатных SmartDNS-посредников и их раздельная маршрутизация `www.google.com`) находится вне контроля AGDNS и задокументирована; переаттестация состава каталога остаётся в `F-029` (1.2.3).
- **Патчер (`CLI (agy)` `1.5.25` и долгосрочная устойчивость):**
  - На реальной установке `%LOCALAPPDATA%\agy\bin\agy.exe` (`281 153 824 B`, `268,1 МиБ`, `v1.5.25`) отсутствуют `agy.version.json`, PE `FileVersion` и `modinfo` (сборка Blaze), а прежний лимит `TryReadGoBuildInfoVersion` (`256 МиБ`) отбрасывал бинарник. Исправлено: поднят лимит до `512 МиБ` + декодирование Go 1.18+ inline varint + криптографически защищённый fallback `TryReadSignedCliVersion` (Authenticode `Google LLC`, non-elevated, без reparse, таймаут 2,5 с).
  - В `agy.exe 1.5.25` 3 из 4 участков правила `agy-cli-eligibility-x64` по-прежнему совпадают, но участок `agy-validate-onboard-x64` изменён компилятором Google. Добавлена поучастковая диагностика `SiteDiagnostics`, честное разделение `HasVaultBackup` и `StaleVaultBackupSha256`/`StaleJournalVersion`, распознавание `ExternalPatch` после обновления и снятие искусственных `MaxVersion` при сохранении fail-closed политики. Обновление байт-сигнатуры для `agy.exe 1.5.25` требует отдельного clean-room анализа новой сборки (применение для `1.5.25` корректно заблокировано).
- **UI/UX:** устранены ложные полосы сигнала в `patchCopySelect`, вложенный скролл и сплошной моноширинный текст в «ТЕХНИЧЕСКИЕ ПОДРОБНОСТИ» (`PatchDetailPanel`), обрезание многострочного вердикта в `DoctorView` и фиксированный DPI диалога сброса настроек.
