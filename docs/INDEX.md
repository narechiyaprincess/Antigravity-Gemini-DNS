# Индекс документации AGDNS

Единая точка навигации и реестр владельцев документации репозитория (SSOT).  
**Локальная сборка 1.2.5.1 (наблюдения каталога от 28.12.2026)** · [Заметки 1.2.5.1](v1.2.5.1/RELEASE_NOTES_1.2.5.1.md) · [Текущий hotfix](v1.2.5.1/README.md) · [Промпт DeepSeek](v1.2.5.1/START_DEEPSEEK.txt) · [Публичные релизы](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases)

| Для работы над 1.2.5.1 | Что здесь хранится |
|---|---|
| [Аудит](v1.2.5.1/AUDIT.md) | Исходный комплект, два манифеста, результаты пересборки и границы доказательств |
| [Бета-функции](v1.2.5.1/BETA.md) | Ожидаемое поведение, понятные подписи RU/EN и состояния ошибок |
| [Очередь](v1.2.5.1/QUEUE.md) · [Журнал](v1.2.5.1/RUN.md) · [Выбор задачи](v1.2.5.1/next.py) | H01–H64, зависимости, доказательства и возобновление работы |
| [Проверки](v1.2.5.1/QA.md) | Ограничения тестового профиля, WinForms, локальный HTML в Playwright, условия завершения |

> [!IMPORTANT]
> Принцип единого источника истины (SSOT): каждая сущность (`QG-xx`, `F-xxx`, `R-xxx`, `EDD-xx`, `ADR-xxx`, `DEC-xxx`, `OVR-xx`, `IMP-xx`, `VS-xx`, `RB-xx`) имеет **одну каноническую запись**. Остальные документы ссылаются на неё по ID и относительной ссылке. Исторические отчёты явно помечены и не выдаются за текущее состояние.

---

**Пользователю** · [Установка и запуск](../README.md) · [Что включать в бета-функциях](BETA_AND_UPDATES_GUIDE.md) · [Изменения 1.2.5](v1.2.5/RELEASE_NOTES_1.2.5.md)

**Разработчику** · [Архитектура](ARCHITECTURE.md) · [CLI](INTERFACES.md) · [Сборка](BUILD.md) · [Тесты](TESTING.md)

**Архив проверки 1.2.5** · [Заметки выпуска 1.2.5](v1.2.5/RELEASE_NOTES_1.2.5.md) · [Решения](v1.2.5/DECISIONS.md) · [Приёмка](v1.2.5/ACCEPTANCE.md). Исторические промежуточные проходы: [Аудит R4](v1.2.5/opencode/AUDIT_R4.md), [Реестр 22.12](v1.2.5/review-2026-12-22/FINDINGS.md), [Полировка 22.12](v1.2.5/review-2026-12-22/POLISH.md). Очередь 1.3.0 приостановлена.

**Архив ветки 1.2.4.x** · [Заметки 1.2.4.2](v1.2.4/RELEASE_NOTES_1.2.4.2.md) · [Заметки 1.2.4.1](v1.2.4/RELEASE_NOTES_1.2.4.1.md) · [Заметки 1.2.4](v1.2.4/RELEASE_NOTES_1.2.4.md) · [Обзор комплекта](v1.2.4/README.md).

В 1.2.5.1 сохраняются пять вкладок, «Настройки → Бета-функции» и только стабильные обновления. См. [QG-03.1](PRODUCT_QUALITY_GUIDELINES.md).

## 1. Полная инвентаризация документации репозитория

### 1.1. Постоянная документация продукта (Living Docs — ветка `1.2.x`)

| Документ | Назначение | Владелец информации | Статус актуальности |
|---|---|---|---|
| [README.md](../README.md) / [README.en.md](../README.en.md) / [docs/EN/README.md](EN/README.md) | Публичный обзор, баннеры, установка, диагностика, патчер, Browser Inject, CLI (RU / EN) | Продукт / Релиз | Актуально для `1.2.5.1` |
| [CHANGELOG.md](../CHANGELOG.md) | История изменений и локальная сборка (`1.0.0`–`1.2.5.1`) | Релиз | Актуально до `1.2.5.1` |
| [LICENSE](../LICENSE) | Лицензия проекта — **MIT License** | Юридический / Владелец | Актуально |
| [SECURITY.md](../SECURITY.md) | Политика безопасности и раскрытия уязвимостей | Безопасность | Актуально |
| [AGENTS.md](../AGENTS.md) | Инварианты и правила работы для AI-агентов и разработчиков | Инженерия | Актуально (подключены `INDEX.md`, `v1.2.5.1/`, `v1.2.5/`, `PRODUCT_QUALITY_GUIDELINES.md`, Visual Design Freeze) |
| [PRODUCT_QUALITY_GUIDELINES.md](PRODUCT_QUALITY_GUIDELINES.md) | **Постоянная спецификация качества (`QG-01`–`QG-22`) и политика Visual Design Freeze** | Качество / Владелец | Утверждённые границы `1.2.x`; бета-функции в Настройках (QG-03.1) |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Архитектура, слои, потоки, инварианты, карта файлов | Архитектура | Актуально для `1.2.5.1` (5 вкладок, бета-функции в настройках, journal-authoritative автоочистка DNS) |
| [OWNERSHIP.md](../src/OWNERSHIP.md) | Контракт владения DNS-политикой (`INV-01`..`INV-12`) и таблица 140 кодов | Движок / Безопасность | Актуально (`OWNERSHIP_DOC_PASS`) |
| [INTERFACES.md](INTERFACES.md) | CLI-флаги, переменные окружения, пути, доступы | Интерфейсы | Актуально для `1.2.5.1` (включая `--browser-detect` и `--browser-inject*`) |
| [COMPATIBILITY-IDENTIFIERS.md](COMPATIBILITY-IDENTIFIERS.md) | Идентификаторы совместимости (`AntigravityDnsUnlocker`, NRPT, Task, Mutex) | Совместимость | Актуально (включая IPC v2 `Local\AntigravityDnsUnlocker-UI/Show-v2-<sidHash>`) |
| [BUILD.md](BUILD.md) | Сборка, упаковка, воспроизводимость | Build / Release | Актуально для `1.2.5.1` |
| [BETA_AND_UPDATES_GUIDE.md](BETA_AND_UPDATES_GUIDE.md) | Автообновления (вкл. GitHub Web Fallback), локальные бета-функции и ограничения `1.2.5.1` | Release / Продукт | Актуально для `1.2.5.1` (включено в `src.zip`) |
| [RELEASE_SIGNING_GUIDE.md](RELEASE_SIGNING_GUIDE.md) | Подтверждение авторства, SSH/GPG-подпись Git, `SHA256SUMS.txt`, Artifact Attestations, Authenticode и публикация | Release / Безопасность | Актуально (включено в `src.zip`) |
| [TESTING.md](TESTING.md) | Уровни доказательств L1–L6, `test.ps1` (`FAST`/`STANDARD`/`RELEASE`), tripwire | QA / Верификация | Актуально |
| [SUPPORT_WALKTHROUGH.md](SUPPORT_WALKTHROUGH.md) | Буклет поддержки RU/EN: Direct/DoH/ALT, правильная копия, stale, restore, redacted evidence, SHA | Поддержка | Актуально |
| [NETWORK_COMPATIBILITY_FIELD_TEST.md](NETWORK_COMPATIBILITY_FIELD_TEST.md) | Регламент ручной нативной проверки с UAC и сетевым снимком | Полевая верификация | Актуально |
| [TEST_STAND.md](TEST_STAND.md) | Постоянный стенд Windows 11, хранение, диагностика, восстановление и граница VM-тестов | QA / Инфраструктура | Текущее состояние и команды |
| [ATTRIBUTION.md](ATTRIBUTION.md) и [licenses/](licenses/) | Атрибуция MIT и 5 обязательных notice-файлов (`AGDNS-SANS-OFL.txt` + 4 Microsoft .NET Windows Desktop) | Лицензирование | Актуально; **не удалять** ни один из 5 файлов в `docs/licenses/` |

### 1.2. Технические спецификации подсистем (`src/*.md`) и тестовые фикстуры

| Документ | Назначение | Статус |
|---|---|---|
| [src/ASSISTED.md](../src/ASSISTED.md) | Контракт `AssistedCoordinator` и CLI `--assisted-*` | Актуально (вкомпилирован в Release) |
| [src/CATALOG.md](../src/CATALOG.md) | Локальный подписанный каталог (`SignedCatalog`, ECDSA P-256, `S08`) | Актуально (основа для `1.3.0`) |
| [src/SCENARIO-PROBES.md](../src/SCENARIO-PROBES.md) | Ограниченные сценарные пробы (`--scenario-probe-*`, `S03`) | Актуально (read-only диагностика) |
| [src/BROKER.md](../src/BROKER.md) | Экспериментальный сервис-брокер (`D-3`) | Санировано в Phase 0.1: явно отмечено **исключение из Release EXE (`BROKER_NOT_IN_RELEASE`, код `3`)** |
| [src/tests/fixtures/baseline-1.1.0/README.md](../src/tests/fixtures/baseline-1.1.0/README.md) | Замороженная историческая фикстура тестов `t1`–`t4` | **Заморожено (не редактировать)** |
| [src/tests/fixtures/release-1.1.0/README.md](../src/tests/fixtures/release-1.1.0/README.md) | Эталонный движок `v1.1.0` для `JC-1` (`Journal.Compat.Tests.ps1`) | **Заморожено (не редактировать)** |

### 1.3. Исторические отчёты и локальные игнорируемые материалы (НЕ источник актуального AS-IS)

| Материал | Назначение | Статус |
|---|---|---|
| [BUILD_FOOTPRINT_AUDIT.md](BUILD_FOOTPRINT_AUDIT.md), [BUILD_OPTIMIZATION_REPORT.md](BUILD_OPTIMIZATION_REPORT.md), [BUILD_REGRESSION_REPORT.md](BUILD_REGRESSION_REPORT.md) | Отчёты оптимизации сборки `AGDNS-121-BUILD-OPT-001` (`19 291 028 B` EXE) | **Исторические (помечены в Phase 0.1):** промежуточный срез до финальной сборки `v1.2.1` (`19 296 582 B`) и смены шрифта на `Segoe UI` |
| `/donors/` *(в `.gitignore`, локальный каталог)* | Политика изоляции сторонних справочных репозиториев | **Вне репозитория и вне MIT:** строго исключён из Git, сборки и `package-source.ps1`; запрещено любое заимствование кода/ассетов |

---

## 2. Архив проектной документации AGDNS 1.2.5

Статусы, планы и подтверждения раздела относятся только к указанным историческим снимкам. Часть локальных ссылок на .work в прежних DNS-аудитах больше не разрешается. Для 1.2.5.1 использовать [актуальную проверку](v1.2.5.1/AUDIT.md).

| Документ | Канонические сведения |
|---|---|
| [Аудит R4](v1.2.5/opencode/AUDIT_R4.md) · [Задача](v1.2.5/opencode/AMBER.md) · [Старт OpenCode](v1.2.5/opencode/START_AMBER.txt) | Исторический Release, контроль R1–R3, завершение R4, R5–R7 и техническая часть R8. Статус HOLD. |
| [AUDIT.md](v1.2.5/AUDIT.md) · [INVENTORY.tsv](v1.2.5/INVENTORY.tsv) · [REPRO.md](v1.2.5/REPRO.md) | Исходный снимок, дефекты и границы доказательств. |
| [Повторный аудит](v1.2.5/review-2026-12-22/README.md) · [Реестр](v1.2.5/review-2026-12-22/FINDINGS.md) · [Доказательства](v1.2.5/review-2026-12-22/EVIDENCE.md) | Состояние после Gemini и изменений UI от 22 декабря. Допуск на дату отчёта HOLD. |
| [Донор](v1.2.5/review-2026-12-22/DONOR.md) · [Полировка](v1.2.5/review-2026-12-22/POLISH.md) | Применимость идей AI Unlocker, границы переноса и проверка UI. |
| [ROADMAP.md](v1.2.5/ROADMAP.md) · [Оставшаяся работа](v1.2.5/review-2026-12-22/NEXT.md) · [ACCEPTANCE.md](v1.2.5/ACCEPTANCE.md) · [Форма](v1.2.5/review-2026-12-22/ACCEPTANCE.tsv) | Требования G01–G14, прежний порядок R1–R8 и условия нового допуска. |
| [GEMINI_RESULT.md](v1.2.5/GEMINI_RESULT.md) · [Стартовое задание](v1.2.5/START_GEMINI.txt) | Состояние G01–G14 на предыдущем EXE. Для нового файла повторите проверку. |
| [TASK_1.2.5.md](v1.2.5/TASK_1.2.5.md) | Архив T0–T9. Решения по навигации и каналу заменены QG-03.1. |
| [DECISIONS.md](v1.2.5/DECISIONS.md) | Решения исполнителя 1.2.5: удаление мёртвого `PatcherCompatMetadata.cs` (T8/R-P6), явные конечные `MaxVersion` (T4/R-P2), отказ от SHA-mask допуска (R-P3), частичный успех fallback-правила (T4/R-P1). |
| [RELEASE_NOTES_1.2.5.md](v1.2.5/RELEASE_NOTES_1.2.5.md) | Актуальные заметки выпуска `1.2.5` (25.12.2026); статус нативных проверок — в [ACCEPTANCE.md](v1.2.5/ACCEPTANCE.md). |
| [DNS](v1.2.5/DNS_AUDIT_1.2.5.md) · [Astra](v1.2.5/DNS_FINAL_ASTRA_REPORT.md) · [Neon](v1.2.5/DNS_FINAL_NEON_REPORT.md) · [Polish](v1.2.5/POLISH_125_REPORT.md) | Предыдущие проверки разных файлов EXE. Не переносить результаты автоматически. |

## 3. Проектная документация AGDNS 1.2.2

| Документ | Канонические сведения |
|---|---|
| [AUDIT_AND_BASELINE.md](v1.2.2/AUDIT_AND_BASELINE.md#final-verdict) | Итоговый вердикт, AS-IS, Git baseline и допуск переноса, историческая карта подсистем, оценка QG-01–QG-22, квитанции и сводка изменений. |
| [FINDINGS_AND_RISKS.md](v1.2.2/FINDINGS_AND_RISKS.md#final-findings) | F-001–F-030, подтверждённые нарушения ownership, проверенные гипотезы и R-001–R-018. |
| [DESIGN_AND_SPEC.md](v1.2.2/DESIGN_AND_SPEC.md#frozen-scope) | Frozen scope, EDD-01–EDD-07 и журнал ADR / DEC / REJ / OVR. Исторические номера DEC не образуют новых решений. |
| [ROADMAP_AND_ACCEPTANCE.md](v1.2.2/ROADMAP_AND_ACCEPTANCE.md#implementation-blueprint) | IMP-01–IMP-15, L1–L6, VS-01–VS-24, RB-01–RB-09, выпуск и границы 1.3.0 (1.2.3 объединена с 1.2.2). |
| [CONSOLIDATION_1.2.2_REPORT.md](v1.2.2/CONSOLIDATION_1.2.2_REPORT.md) | Консолидированный отчёт 1.2.2: матрица переноса 1.2.3, аудит и карта зависимостей, реестр дефектов, живая аттестация 22 провайдеров, совместимость, QA/Native/RC квитанции. |
| [RELEASE_NOTES_1.2.2.md](v1.2.2/RELEASE_NOTES_1.2.2.md) | Готовые пользовательские Release Notes для публикации v1.2.2 на GitHub (RU + EN summary, требования, контрольные суммы, известные ограничения). |
| [FINAL_RELEASE_AUDIT_1.2.2.md](v1.2.2/FINAL_RELEASE_AUDIT_1.2.2.md) | Финальный доказательный отчёт готовности v1.2.2: визуальные исправления, замеры производительности ДО/ПОСЛЕ, Release Acceptance Gates (`G01`–`G17`), состав поставки и итоговый вердикт. |

## 4. Проектная документация AGDNS 1.3.0

[Канонический комплект 1.3.0](v1.3.0/README.md) содержит продуктовую концепцию, архитектуру, scope, дизайн-систему, roadmap и Definition of Done. Проектирование завершено, реализация и приёмка по этому комплекту не начинались. Исторический [финальный аудит 1.2.2](v1.2.2/FINAL_RELEASE_AUDIT_1.2.2.md) сохраняет квитанции в привязке к своим артефактам.

1. Перед правками ознакомьтесь с [AGENTS.md](../AGENTS.md), [ARCHITECTURE.md](ARCHITECTURE.md), [src/OWNERSHIP.md](../src/OWNERSHIP.md) и [PRODUCT_QUALITY_GUIDELINES.md](PRODUCT_QUALITY_GUIDELINES.md).
2. После проверки изоляции по [TESTING.md](TESTING.md) используйте `src\tools\test.ps1 -Mode FAST`, для полной — `-Mode STANDARD`; сборка Release EXE выполняется через `src\app\Build.ps1`.
3. Первая итерация 1.3.0 — M0 по [Master Roadmap](v1.3.0/MASTER_ROADMAP.md). Она закрепляет исходники, артефакт, профиль стенда и сопоставимые замеры до реализации.
