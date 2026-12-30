# Интерфейсы: CLI, окружение, пути, доступы

> Публичного HTTP API нет. Бета-центр может открыть локальные слушатели CONNECT, UDP DNS и TCP 443.
> Внешние обращения включают запросы к DNS-провайдерам, сетевые пробы и проверку обновлений.
> Учитывайте [ограничения экспериментального релея](BETA_AND_UPDATES_GUIDE.md). Ключ подписи каталога в поставку не входит.


## Команды продукта (релизный exe)

| Команда | Что делает | Нужен админ |
| --- | --- | --- |
| *(без аргументов)* | открыть окно | нет |
| `--status` / `--diagnose` | JSON-статус / диагностика моста (чтение) | нет |
| `--enable [--repair]` / `--restore` / `--resolve-conflicts [--resolve-nrpt] [--resolve-hosts] [--resolve-doh] [--resolve-firewall] [--resolve-stale] [--resolve-zapret] [--alt-hosts] [--permanent-cleanup]` / `--resolve-zapret` / `--rollback-conflicts` | поставить / снять мост; устранить / откатить сетевые конфликты (включая исключения Zapret) или включить запасной режим `hosts` | **UAC** |
| `--network [--servers <csv>] [--template <url>] [--profile <имя>] [--plain]` | preflight провайдера (чтение) | нет |
| `--preflight` | проверка CIM/WMI перед запросом UAC | нет |
| `--doctor` | самодиагностика по слоям (JSON; 0/1/2), включая состояние `BrowserInject`, встроенные VPN браузеров и резолв `ai.google.dev` / `antigravity-unleash.goog` | нет |
| `--browser-detect` | диагностика установленных браузеров (16 продуктов, `CityHash64` для нескольких Firefox, `UserChoice` default, DoH/TRR/VPN, JSON) | нет |
| `--browser-inject <ids\|all> [--browser-quic-compat] [--firefox-direct]` | обратимо применить политики DNS браузеров (HKLM Chromium, Firefox Smart Split `excluded-domains` или Direct Disable `Enabled=0`/`Locked=1`, атомарный патч закрытой Opera `Local State`, включая запуск из повышенной консоли) с бэкапом и защитой чужих GPO | **UAC** (кроме Opera) |
| `--browser-inject-rollback [--browser-id <id>]` | drift-safe откат политик Browser Inject (всех или выбранного браузера); также выполняется автоматически при `--restore` | **UAC** (если есть машинный бэкап) |
| `--port53` | список обнаруженных локальных TCP/UDP listeners на 53 (JSON), IPv4/IPv6, exit 1 при наличии | нет |
| `--profiles-list` / `--codes-list` | каталог профилей (встроенные + пользовательские) / таблица сообщений | нет |
| `--custom-profile-list` / `--custom-profile-add --name <имя> --template <url> [--servers <csv>] [--note <текст>] [--id <id>]` / `--custom-profile-remove <id>` / `--custom-profile-test <id\|имя>` / `--custom-profile-export <file>` / `--custom-profile-import <file> [--replace]` / `--custom-profile-reset` | управление пользовательскими DNS/DoH-профилями (`custom-profiles.json`), read-only проверка L1–L4, экспорт/импорт и сброс | нет |
| `--bootstrap <host\|url>` / `--bootstrap-resolvers <host>` | найти адреса и проверить / показать план | нет |
| `--benchmark [--attempts N] [--budget S] [--only …] [--no-history]` | замер провайдеров (сеть) | нет |
| `--autostart-status\|-enable\|-disable` | автозапуск (HKCU Run) | нет |
| `--config-export <file>` / `--config-import <file>` | настройки одним JSON | нет |
| `--recovery-instructions <state.json\|->` | ручные шаги восстановления (текст) | нет |
| `--verify-scripts` / `--export-scripts <dir>` | проверить staged-скрипты / выгрузить их | нет |
| `--version` / `--help [--en]` | версия / справка на русском (по умолчанию) или английском (`--en`; релиз скрывает `#if TESTS`-команды) | нет |
| `--antigravity`, `--ide`, `--cli`, `--gemini-desktop` (`--gemini`), `--browser`, `--no-core`, `--google` | выбор из 5 профилей служб (`--google` — устаревший алиас `--gemini` + `--browser`) | — |
| `--patcher-status [antigravity\|ide\|cli]` / `--patcher-scan [antigravity\|ide\|cli]` | Сводка (включая общий предикат `Severity`: `Ok` / `Warning` / `Fail`) / полный анализ (строго только чтение, не удаляет маркеры pending). | нет |
| `--patcher-dry-run <antigravity\|ide\|cli> [--rule <id>] [--patcher-test-root <dir>]` | предпросмотр байтовых/текстовых правок без записи | нет |
| `--patcher-apply <antigravity\|ide\|cli> --rule <id> [--expected-hash <sha256>]` | применить проверенное правило с резервной копией в vault и очисткой кэша | **UAC** (если нет прав записи) |
| `--patcher-restore <antigravity\|ide\|cli>` | откатить цель по хешу оригинала из vault | **UAC** (если нет прав записи) |
| `--catalog-local-ui\|status\|import\|rollback <dir> <roots.json> [<signed.json>]` | локальный тестовый подписанный каталог (без изменения native policy и TrustGrant) | нет |
| `--minimized` | окно свёрнутым (для автозапуска) | нет |

### Бета-функции

В окне приложения откройте **Настройки → Бета-функции → Настроить и проверить**. Исключения находятся в разделе прокси, сведения о версиях — в диагностике приложений. [Справка](BETA_AND_UPDATES_GUIDE.md).

Команды выполняются по явному запуску. У диагностических команд допустим `--en`. Поддержка `--beta-egress` включена в `BetaCli.cs` и справку `--help` / `--help --en`.

| Команда | Эффект |
|---|---|
| `--beta-diag` / `--beta-log-scan` | Разовое чтение журналов клиентов по вашей явной команде (игнорирует фоновый переключатель `BetaClientLogDiagnostics` для UI/отчётов). Обе команды пишут пояснение в `stderr`; `--beta-diag` дополнительно возвращает `LogReadMode` и `LogReadNotice` в JSON (схема `stdout` у `--beta-log-scan` не меняется). |
| `--beta-targets` / `--beta-egress` | Инвентаризация установок / сведения о сетевых интерфейсах и прокси. |
| `--beta-pac-preview` | В 1.2.5.1 печатает только отметку `BETA_EXTENSION_DEFERRED_1_2_5` (активный PAC отложен, скрипт не выдаётся). |
| `--beta-check-bypass <host[:port]>` | Совпадение даёт exit 0, отсутствие совпадения — 1, отклонённая цель — 2 (`INVALID_TARGET`). Проверьте также массив Errors. |
| `--beta-report-save <path>` | Записывает отчёт, существующий файл может быть заменён. Выбирайте новый путь. В 1.2.5.1 CLI собирает отчёт без объекта запущенных служб. Значения False и 0 в этом файле сами по себе не подтверждают остановку служб в GUI. |
| `--beta-native-host` | Служебный цикл Native Messaging через stdin/stdout. В 1.2.5.1 эксперимент отложен: `set_mode=proxy` отклоняется, статус всегда `off`. Не используйте для проверки доступности браузера. |

Служебные (вызывает только сам продукт): `--network-worker [--session]`, `--integration`,
`--operation-id <32hex> --not-after-ms <ms> [--prepared-revision <64hex> --prepared-until-ms <ms> --route-expected <64hex>]`,
`--elevated-startup-enable|disable|xml`, `--patcher-elevated-apply|restore <target> --operation-id <id> --not-after-ms <ms>`,
`--apply-update --update-target <exe> --update-pid <pid> --update-expected-sha <64hex> [--update-minimized]`,
`--post-update-cleanup <stage-dir>`, `--assisted-*`, `--scenario-probe-*`, `--policy-*`.

## Команды тестового exe (`src/tests`)

`--self-test` (`OFFLINE_WIRE_PASS`, вкл. тесты патчера, конфликт-резолвера, updater и hardening; точный счётчик фиксируется в логе `self_test.txt`), `--all-contract-tests [assembly]`, `--conflict-resolution-test`, `--patcher-self-test`, `--ui-smoke <png> [--states] [--en] [--dpi N] [--bench]`,
`--ui-surfaces`, `--ui-stress`, `--benchmark-synthetic <json>`, `--bootstrap-synthetic|alternative-synthetic|health-synthetic|connect-synthetic <json>`,
`--prepare-reader-test` / `--prepare-reader-live-test <session|one-shot>`, `--network-lifetime-test`, `--route-contract-test`, `--transport-comparison-test`,
`--semantic-trust-test`, `--catalog-evidence-test`, `--benchmark-coverage-test`, `--catalog-contract-test`,
`--assisted-contract-test`, `--scenario-contract-test`, `--policy-contract-test`, `--foundation-test`,
`--elevated-ui-contract-test`, `--autostart-ui-contract-test`, `--autostart-registry-contract-test`, `--autostart-registry-fixture <dir>`,
`--startup-protocol-contract-test`, `--startup-process-contract-test`, `--startup-runner-parent-fixture <dir>`,
`--uikit-boundary-contract-test`, `--ui-session-contract-test`, `--ui-seam-contract-test`, `--trust-dependency-contract-test`,
`--durable-path-contract-test`, `--recovery-ui-contract-test`, `--mutation-ui-contract-test`, `--diagnostic-ui-contract-test`,
`--read-ui-contract-test`, `--browser-contract-test`, `--legacy-admission-test`, `--legacy-expired-admission-test`,
`--prepare-reader-fixture <a b>`, `--prepare-reader-parent-fixture <dir>`.

Релизный exe на перечисленные самостоятельные тестовые команды отвечает `TEST_STAND_NOT_IN_RELEASE` (код 3); на `--broker-*` —
`BROKER_NOT_IN_RELEASE` (код 3).

`--patcher-test-root <абсолютный-каталог>` — параметр патчера, не самостоятельная команда: Release допускает его для read-only `--patcher-scan`/`--patcher-dry-run`, а мутации фикстур требуют тестовой сборки. Elevated worker этот параметр отклоняет.

## Переменные окружения

| Переменная | Где | Смысл |
| --- | --- | --- |
| `AGDNS_DOTNET` | сборка | путь к `dotnet` (иначе из PATH) |
| `AGDNS_MIN_FREE_GB` | сборка | минимум свободного места (по умолчанию 10 ГБ) |
| `AGDNS_EXE` | E2E/тиры | путь к **релизному** exe под проверкой |
| `AGDNS_TEST_EXE` | E2E/тиры | путь к тестовому EXE. `verify.ps1` задаёт его вместе с SHA и размером. Registry fixture требует проверенный стенд |
| `AGDNS_TEST_STAGING_ROOT` | тесты | абсолютный корень staging для `ScriptStore` (в элевированном процессе игнорируется) |
| `AGDNS_PERF` | диагностика | включить локальный журнал фаз (schema 2, tab-separated) в указанный файл на fixed-диске |
| `AGDNS_ENGINE_TRIPWIRE` | ENGINE_PS | путь к файлу с tripwire-функциями |
| `AGDNS_ENGINE_EXPECTED_GAPS` | ENGINE_PS | ожидаемое число `GAP`-строк |
| `AGDNS_TEST_PSMODULEPATH`, `AGDNS_TEST_RUN_KEY` | E2E | изоляция модулей/ключа фикстур в тестах |
| `AGDNS_FAKE_CIM`, `AGDNS_FAKE_CIM_LOG` | Doctor-фикстуры | подмена CIM-ответов в тестах |
| `AGDNS_PREPARE_FIXTURE_MARKER`, `AGDNS_PREPARE_FIXTURE_NAMESPACE` | E2E | маркеры фикстуры prepare-reader |
| `AGDNS_RESOURCE_FIXTURE_FAIL` | E2E | имитация отказа ресурса |
| `AGDNS_UI_CAPTURE` | UI-смок | куда складывать кадры |
| `AGDNS_SKIP_UI_STRESS` | E2E / `test.ps1` | при `1` пропускает `--ui-stress` внутри `run_offline_e2e_tests.ps1` (используется в `STANDARD`, остаётся обязательным в `RELEASE`/`verify.ps1`) |

Ни одна из них не нужна для обычной работы; все — сборка/стенд.

## Пути и системные объекты

| Объект | Значение |
| --- | --- |
| `%ProgramData%\AntigravityDnsUnlocker\` | `state.json`, `state.previous.json`, `conflict-backup.json`, `browser-policy-backup.json` (pre-image HKLM политик и `policies.json` Browser Inject), `operation.lock`, `bin\<sha16>\`, `receipts\`, `operation-<id>.json`; ACL: SYSTEM + Administrators full, owner Administrators. Изолированный каталог патчера `patcher\`: `patcher-journal.json` (CAS), `patcher.lock`, `backups\<ORIG_SHA256>.bin`, `receipts\patcher-receipt-<32hex>.json` |
| `%LocalAppData%\AntigravityDnsUnlocker\` | `settings.json`, `custom-profiles.json` (пользовательские DoH-профили, схема v1, до 32 записей), `conflict-user-backup.json`, `browser-user-backup.json` (SHA-256 pre-image Opera `Local State`), `pending-<id>.json` (admission до UAC), `last-operation.json`, `bin\<hash16>\` (staging неэлевированного процесса), `updates\stage-<id>\` (временный staging скачанных обновлений GitHub Releases); отдельно `patcher-pending\patcher-pending-<32hex>.json` для UAC патчера |
| `HKCU\Software\AgDnsTest` | только фикстуры тестов; самотест создаёт и удаляет, gate требует отсутствия перед стартом |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AntigravityDnsUnlocker` | автозапуск |
| Задача планировщика `AGDNS Elevated Logon` | опциональный элевированный автозапуск (highest run level, интерактивная, не SYSTEM) |
| NRPT / DoH | NRPT ограничивает выбранные домены каталога; DoH-регистрации задаются системно для IP провайдера, без изменения DNS-серверов адаптеров. Владение и условия сохранения общих регистраций определяет журнал |

## Доступы

- **Пользователь:** чтение статуса, окно, настройки — без прав администратора.
- **Администратор (UAC):** `--enable`/`--restore`, установка задачи, запись в `%ProgramData%`.
- **SYSTEM/Administrators:** владельцы защищённого каталога; Users — только чтение/выполнение.
- **Gate:** одноразовый неэлевированный интерактивный профиль Win11 guest (`QEMU` / `Windows Sandbox`, отдельный SID);
  см. `docs/BUILD.md`.
- **Облака/аккаунты:** не используются. Внешние сети — DoH/TLS-проверки провайдеров и опциональная проверка/загрузка обновлений по HTTPS с GitHub Releases (`api.github.com` / `github.com` / `objects.githubusercontent.com`, отключаемо в настройках).
