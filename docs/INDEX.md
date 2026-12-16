# Индекс документации AGDNS

Единая точка навигации и реестр владельцев документации репозитория (SSOT).  
Текущий публичный релиз — **1.2.4.1** ([CHANGELOG.md](../CHANGELOG.md), [Релиз на GitHub](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.1), [Заметки к релизу 1.2.4.1](v1.2.4/RELEASE_NOTES_1.2.4.1.md), исторический аудит `1.2.2` — в [FINAL_RELEASE_AUDIT_1.2.2.md](v1.2.2/FINAL_RELEASE_AUDIT_1.2.2.md)).

> [!IMPORTANT]
> Принцип единого источника истины (SSOT): каждая сущность (`QG-xx`, `F-xxx`, `R-xxx`, `EDD-xx`, `ADR-xxx`, `DEC-xxx`, `OVR-xx`, `IMP-xx`, `VS-xx`, `RB-xx`) имеет **одну каноническую запись**. Остальные документы ссылаются на неё по ID и относительной ссылке. Исторические отчёты явно помечены и не выдаются за текущее состояние.

---

**Релиз 1.2.4 / 1.2.4.1** · [Заметки к релизу 1.2.4.1](v1.2.4/RELEASE_NOTES_1.2.4.1.md) · [Обзор комплекта 1.2.4](v1.2.4/README.md) · [Заметки к релизу 1.2.4](v1.2.4/RELEASE_NOTES_1.2.4.md) · [Исследование браузеров](v1.2.4/BROWSER_DNS_RESEARCH.md) · [Каталог доменов Google/AI](v1.2.4/GOOGLE_DOMAINS_CATALOG.md) · [Спецификация патча 1.2.4](v1.2.4/PATCH_1_2_4_BROWSER_INJECT_SPEC.md).

## 1. Полная инвентаризация документации репозитория

### 1.1. Постоянная документация продукта (Living Docs — ветка `1.2.x`)

| Документ | Назначение | Владелец информации | Статус актуальности |
|---|---|---|---|
| [README.md](../README.md) / [README.en.md](../README.en.md) / [docs/EN/README.md](EN/README.md) | Публичный обзор, баннеры, установка, диагностика, патчер, Browser Inject, CLI (RU / EN) | Продукт / Релиз | Актуально для `1.2.4.1` |
| [CHANGELOG.md](../CHANGELOG.md) | Публичная история изменений (`1.0.0`–`1.2.4.1`) | Релиз | Актуально до `1.2.4.1` |
| [LICENSE](../LICENSE) | Лицензия проекта — **MIT License** | Юридический / Владелец | Актуально |
| [SECURITY.md](../SECURITY.md) | Политика безопасности и раскрытия уязвимостей | Безопасность | Актуально |
| [AGENTS.md](../AGENTS.md) | Инварианты и правила работы для AI-агентов и разработчиков | Инженерия | Актуально (подключены `INDEX.md`, `v1.2.4/`, `PRODUCT_QUALITY_GUIDELINES.md`, Visual Design Freeze) |
| [PRODUCT_QUALITY_GUIDELINES.md](PRODUCT_QUALITY_GUIDELINES.md) | **Постоянная спецификация качества (`QG-01`–`QG-22`) и политика Visual Design Freeze** | Качество / Владелец | Утверждённые границы `1.2.x` |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Архитектура, слои, потоки, инварианты, карта файлов | Архитектура | Актуально для `1.2.4` (включая `BrowserPolicyInjector` и `AGDNS Sans`) |
| [OWNERSHIP.md](../src/OWNERSHIP.md) | Контракт владения DNS-политикой (`INV-01`..`INV-12`) и таблица 136 кодов | Движок / Безопасность | Актуально (`OWNERSHIP_DOC_PASS`) |
| [INTERFACES.md](INTERFACES.md) | CLI-флаги, переменные окружения, пути, доступы | Интерфейсы | Актуально для `1.2.4` (включая `--browser-detect` и `--browser-inject*`) |
| [COMPATIBILITY-IDENTIFIERS.md](COMPATIBILITY-IDENTIFIERS.md) | Идентификаторы совместимости (`AntigravityDnsUnlocker`, NRPT, Task, Mutex) | Совместимость | Актуально (включая IPC v2 `Local\AntigravityDnsUnlocker-UI/Show-v2-<sidHash>`) |
| [BUILD.md](BUILD.md) | Сборка, упаковка, воспроизводимость | Build / Release | Актуально для `1.2.4` |
| [RELEASE_SIGNING_GUIDE.md](RELEASE_SIGNING_GUIDE.md) | Подтверждение авторства, SSH/GPG-подпись Git, `SHA256SUMS.txt`, Artifact Attestations и статус Authenticode | Release / Безопасность | Актуально (включено в `src.zip`) |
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
| `/donors/` *(в `.gitignore`, удалён из рабочего каталога)* | Политика изоляции сторонних справочных репозиториев | **Вне репозитория и вне MIT:** строго исключён из Git, сборки и `package-source.ps1`; запрещено любое заимствование кода/ассетов |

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

Релиз **1.2.4.1** собран и прошёл полную офлайн-верификацию (`STANDARD` 29/29: `PATCHER_SELF_TEST_PASS 298`, `ALL_CONTRACTS`, `ENGINE_PS`, `E2E_OFFLINE`, `UI_SURFACES`, `UI_SCALE` 96–192 DPI RU/EN, воспроизводимая сборка из `AGDNS-1.2.4.1-src.zip`); подробности — в [CHANGELOG.md](../CHANGELOG.md) и [v1.2.4/RELEASE_NOTES_1.2.4.1.md](v1.2.4/RELEASE_NOTES_1.2.4.1.md).

1. Перед правками ознакомьтесь с [ARCHITECTURE.md](ARCHITECTURE.md), [src/OWNERSHIP.md](../src/OWNERSHIP.md) и [PRODUCT_QUALITY_GUIDELINES.md](PRODUCT_QUALITY_GUIDELINES.md).
2. Для быстрой проверки используйте `src\tools\test.ps1 -Mode FAST`, для полной — `-Mode STANDARD`; сборка Release EXE выполняется через `src\app\Build.ps1`.
3. Новые функции и архитектурные изменения планируются отдельно для ветки `1.3.0`.
