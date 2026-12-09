# Индекс документации Antigravity-Gemini DNS (AGDNS)

Единая точка навигации и реестр владельцев документации репозитория (SSOT).  
Текущий публичный релиз **1.2.1**. Консолидированный Release Candidate **1.2.2** (включая ранее планировавшиеся задачи 1.2.3; отдельная ветка 1.2.3 отменена) прошёл финальную полировку и предрелизный аудит готовности — см. [FINAL_RELEASE_AUDIT_1.2.2.md](v1.2.2/FINAL_RELEASE_AUDIT_1.2.2.md) и [RELEASE_NOTES_1.2.2.md](v1.2.2/RELEASE_NOTES_1.2.2.md).

> [!IMPORTANT]
> Принцип единого источника истины (SSOT): каждая сущность (`QG-xx`, `F-xxx`, `R-xxx`, `EDD-xx`, `ADR-xxx`, `DEC-xxx`, `OVR-xx`, `IMP-xx`, `VS-xx`, `RB-xx`) имеет **одну каноническую запись**. Остальные документы ссылаются на неё по ID и относительной ссылке. Исторические отчёты явно помечены и не выдаются за текущее состояние.

---

## 1. Полная инвентаризация документации репозитория

### 1.1. Постоянная документация продукта (Living Docs — актуальна для `1.2.1` / `1.2.x`)

| Документ | Назначение | Владелец информации | Статус актуальности |
|---|---|---|---|
| [README.md](../README.md) / [README.en.md](../README.en.md) / [docs/EN/README.md](EN/README.md) | Публичный обзор, баннеры, установка, диагностика, патчер, CLI (RU / EN) | Продукт / Релиз | Публичная витрина GitHub и локализации актуализированы под `1.2.2` (главный баннер `assets/brand/readme-hero-1.2.2.jpg`, остальные ассеты сохранены без изменений; публикация `v1.2.2` выполняется отдельно) |
| [CHANGELOG.md](../CHANGELOG.md) | Публичная история изменений (`1.0.0`–`1.2.2`) | Релиз | Актуально для финального RC 1.2.2 |
| [LICENSE](../LICENSE) | Лицензия проекта — **MIT License** | Юридический / Владелец | Актуально, побайтово совпадает с GitHub `v1.2.1` |
| [SECURITY.md](../SECURITY.md) | Политика безопасности и раскрытия уязвимостей | Безопасность | Актуально (в GitHub `main` существует расширенная версия 5.8 КБ — учитывать при синхронизации Git) |
| [AGENTS.md](../AGENTS.md) | Инварианты и правила работы для AI-агентов и разработчиков | Инженерия | Санировано в Phase 0.1 (подключены `INDEX.md`, `PRODUCT_QUALITY_GUIDELINES.md`, Visual Design Freeze) |
| [PRODUCT_QUALITY_GUIDELINES.md](PRODUCT_QUALITY_GUIDELINES.md) | **Постоянная спецификация качества (`QG-01`–`QG-22`) и политика Visual Design Freeze** | Качество / Владелец | Консолидировано в Phase 0.1 (утверждённые границы `1.2.x`) |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Архитектура, слои, потоки, инварианты, карта файлов | Архитектура | Санировано в Phase 0.1 (исправлены ссылки на `DoctorView` и `Custom`-профили) |
| [OWNERSHIP.md](../src/OWNERSHIP.md) | Контракт владения DNS-политикой (`INV-01`..`INV-12`) и таблица 129 кодов | Движок / Безопасность | Актуально (`OWNERSHIP_DOC_PASS 6`) |
| [INTERFACES.md](INTERFACES.md) | CLI-флаги, переменные окружения, пути, доступы | Интерфейсы | Санировано в Phase 0.1 (дополнены флаги `--resolve-*`/`--alt-hosts`/`--permanent-cleanup`, снята протухшая цифра `3467`, отмечен `F-020`) |
| [COMPATIBILITY-IDENTIFIERS.md](COMPATIBILITY-IDENTIFIERS.md) | Идентификаторы совместимости (`AntigravityDnsUnlocker`, NRPT, Task, Mutex) | Совместимость | Актуально (включая IPC v2 `Local\AntigravityDnsUnlocker-UI/Show-v2-<sidHash>`) |
| [BUILD.md](BUILD.md) | Сборка, упаковка, воспроизводимость | Build / Release | Актуально для `1.2.2` |
| [RELEASE_SIGNING_GUIDE.md](RELEASE_SIGNING_GUIDE.md) | Подтверждение авторства, SSH/GPG-подпись Git, `SHA256SUMS.txt`, Artifact Attestations и статус Authenticode | Release / Безопасность | Актуально (включено в `src.zip`) |
| [TESTING.md](TESTING.md) | Уровни доказательств L1–L6, `test.ps1` (`FAST`/`STANDARD`/`RELEASE`), tripwire | QA / Верификация | Актуально |
| [NETWORK_COMPATIBILITY_FIELD_TEST.md](NETWORK_COMPATIBILITY_FIELD_TEST.md) | Регламент ручной нативной проверки с UAC и сетевым снимком | Полевая верификация | Актуально |
| [TEST_STAND.md](TEST_STAND.md) | Постоянный стенд Windows 11, хранение, диагностика, восстановление и граница VM-тестов | QA / Инфраструктура | Текущее состояние и команды |
| [ATTRIBUTION.md](ATTRIBUTION.md) и [licenses/](licenses/) | Атрибуция MIT и 4 обязательных notice-файла Microsoft .NET Windows Desktop | Лицензирование | Актуально; **не удалять** ни один из 4 файлов в `docs/licenses/` |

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
| `/donors/confeden-Antigravity-0d0339e/` *(в `.gitignore`)* | Локальный справочный сторонний проект под проприетарной *AI Unlocker Source-Available Restricted Use License v2.0* | **Вне репозитория и вне MIT:** строго исключён из Git, сборки и `package-source.ps1`; запрещено любое заимствование кода/ассетов |

---

## 2. Проектная документация AGDNS 1.2.2

| Документ | Канонические сведения |
|---|---|
| [AUDIT_AND_BASELINE.md](v1.2.2/AUDIT_AND_BASELINE.md#final-verdict) | Итоговый вердикт, AS-IS, Git baseline и допуск переноса, историческая карта подсистем, оценка QG-01–QG-22, квитанции и сводка изменений. |
| [FINDINGS_AND_RISKS.md](v1.2.2/FINDINGS_AND_RISKS.md#final-findings) | F-001–F-030, подтверждённые нарушения ownership, проверенные гипотезы и R-001–R-018. |
| [DESIGN_AND_SPEC.md](v1.2.2/DESIGN_AND_SPEC.md#frozen-scope) | Frozen scope, EDD-01–EDD-07 и журнал ADR / DEC / REJ / OVR. Исторические номера DEC не образуют новых решений. |
| [ROADMAP_AND_ACCEPTANCE.md](v1.2.2/ROADMAP_AND_ACCEPTANCE.md#implementation-blueprint) | IMP-01–IMP-15, L1–L6, VS-01–VS-24, RB-01–RB-09, выпуск и границы 1.3.0 (1.2.3 объединена с 1.2.2). |
| [CONSOLIDATION_1.2.2_REPORT.md](v1.2.2/CONSOLIDATION_1.2.2_REPORT.md) | Консолидированный отчёт 1.2.2: матрица переноса 1.2.3, аудит и карта зависимостей, реестр дефектов, живая аттестация 22 провайдеров, совместимость, QA/Native/RC квитанции. |
| [RELEASE_NOTES_1.2.2.md](v1.2.2/RELEASE_NOTES_1.2.2.md) | Готовые пользовательские Release Notes для публикации v1.2.2 на GitHub (RU + EN summary, требования, контрольные суммы, известные ограничения). |
| [FINAL_RELEASE_AUDIT_1.2.2.md](v1.2.2/FINAL_RELEASE_AUDIT_1.2.2.md) | Финальный доказательный отчёт готовности v1.2.2: визуальные исправления, замеры производительности ДО/ПОСЛЕ, Release Acceptance Gates (`G01`–`G17`), состав поставки и итоговый вердикт. |

## 3. Текущий статус и вход в дальнейшую разработку

Реализация и финальный hardening кандидата **1.2.2** завершены (`STANDARD` 29/29, `--ui-stress`, 3-кратная побайтовая воспроизводимость); подробности — в [FINAL_RELEASE_AUDIT_1.2.2.md](v1.2.2/FINAL_RELEASE_AUDIT_1.2.2.md) и [RELEASE_NOTES_1.2.2.md](v1.2.2/RELEASE_NOTES_1.2.2.md).

1. Перед правками ознакомьтесь с [AGENTS.md](../AGENTS.md), [ARCHITECTURE.md](ARCHITECTURE.md), [src/OWNERSHIP.md](../src/OWNERSHIP.md) и [PRODUCT_QUALITY_GUIDELINES.md](PRODUCT_QUALITY_GUIDELINES.md).
2. Для быстрой проверки используйте `src\tools\test.ps1 -Mode FAST`, для полной — `-Mode STANDARD`; сборка Release EXE выполняется через `src\app\Build.ps1`.
3. Новые функции и архитектурные изменения планируются отдельно для ветки `1.3.0` после публикации тега `v1.2.2`.
