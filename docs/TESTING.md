# Тесты и проверки

> **Изоляция 1.2.5 (актуализировано 25.12.2026).** Изоляция тестов подтверждена через `TRIPWIRE_SELFCHECK` и `PatcherIsolation`. При этом прямой запуск `Engine.ConflictResolution.Tests.ps1` на хосте по-прежнему опасен (поиск команды может загрузить `NetSecurity` поверх тестовой функции). Запускайте Engine-тесты только через `src\tests\run_engine_ps_tests.ps1` или `src\tools\test.ps1` в одноразовом неадминистративном профиле и не повышайте права для устранения ошибок тестов.

Реальные UAC/NRPT/DoH-мутации выполняются отдельно на согласованном стенде со снимками до и после. Уровни тестов ниже отличаются от сетевых слоёв Doctor L1–L5.

## Локальная сборка 1.2.5.1

Сравните SHA-256 нового манифеста с полем `SourceManifestSHA256` сохранённого прогона и проверьте SHA-256 обоих EXE. Изменение корневого README требует нового прогона для подтверждения всего дерева. Изменение упакованной документации требует новой проверки ZIP. Сохранённые результаты 1.2.5 и 1.2.5.1 учитывайте раздельно.

Для бета-центра проверяйте фактические состояния переключателей и служб независимо. Скриншот выключенного прокси с надписью о прямом трафике требует проверки текста. Автоматический контроль границ не проверяет смысл. Для WinForms используйте родные UI-тесты. Playwright подходит для HTML-инструкции и локального просмотра снимков. Не направляйте браузер на реальные профили или сайты.

## Уровни доказательств

L1 — статические контракты и состав. L2 — изолированное поведение. L3 — межмодульные, ACL и API-контракты. L4 — мок-интеграция, off-screen UI и автономные проверки кандидата. L5 — реальный Windows на согласованном стенде. L6 — реальные сетевые сценарии. Полная матрица версии 1.2.2 ведётся в `docs/v1.2.2/ROADMAP_AND_ACCEPTANCE.md`. Строгий `verify.ps1` работает в L1–L4. Native readiness проверяет пригодность стенда. Пройденный L5 требует собственного протокола с хешем EXE и квитанциями before/after.

## Режимы единого раннера (`src/tools/test.ps1`)

- `FAST`: `BUILD_TESTS` + `SELF_TEST` + статические `OWNERSHIP_DOC`, `SOURCE_MANIFEST`, `FREEZE_CLEANUP`. SELF_TEST использует временные HKCU fixtures.
- `STANDARD`: все шаги `FAST` + `BUILD_RELEASE` + `BUILD_RELEASE_DLL` (`NO_TEST_STAND`) + `ALL_CONTRACTS` + `REGISTRY_STAND` + `ENGINE_PS` + `GATE_EVIDENCE` + `GATE_WRAPPER` + `TOOLING_TESTS` + `UI_SMOKE` + `UI_SMOKE_STATES` + `UI_SURFACES` + 10× `UI_SCALE` (RU/EN при 96/120/144/168/192 DPI) + дедуплицированный `E2E_OFFLINE` (`AGDNS_SKIP_UI_STRESS=1`).
- `RELEASE`: запускает `src/tools/verify.ps1 -Tag <Tag>-verify` (включая `EMPTYDIR`, `--ui-stress` и проверку disposable profile), пробрасывает `-NoBuild`, `-DisposableProfileSid`, `-OwnerProfileSid` и опционально `-Publish`.
- `EXTENDED`: `RELEASE` + мутационное тестирование (`python src/tools/mutate.py <MutantSpec>` при переданном `-MutantSpec`, иначе синтаксическая проверка `py_compile`).

Перед FAST/STANDARD проверьте из вызывающего процесса, что `HKCU:\Software\AgDnsTest` отсутствует, и используйте одноразовый неадминистративный профиль. В 1.2.2 (`F-028` / `IMP-14`) `finally` не удаляет предварительно существовавший ключ при отказе preflight (покрыто regression-тестом). При офлайн-сборке без доступа к NuGet локальный источник пакетов передаётся раннеру штатно: `test.ps1 -RestoreSource <каталог>` (пробрасывается в сборку TESTS, сборку Release и Release DLL; глобальные настройки NuGet не меняются, обычный режим без параметра не изменён).

`verify.ps1` в режиме строгого допуска требует SID одноразовой сессии и отличный SID владельца, неповышенный PowerShell и Explorer одноразового профиля. Совпадающие hash и свежий `gate-result.json` со статусом `PASS` подтверждают exact-source verification. Exit 0 с `TESTS_PASS_SOURCE_UNPROVEN` оставляет этот гейт открытым. Ключ `-Publish` меняет локальный путь EXE и ярлык; обычная верификация его не требует.

## Офлайн-команды

FAST/STANDARD сохраняют EXE в `src\.work\logs\<Tag>\tests\` и (для STANDARD) `release\`. Пути `.work\build-tests\` и `src\.work\build\` в примерах ниже относятся к отдельным запускам `src\tests\Build-Tests.ps1` и `src\app\Build.ps1` с их стандартными выходами, а не к результату только что выполненного единого раннера; не подменяйте текущий кандидат старым EXE из этих папок.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode FAST
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD
.\.work\build-tests\AGDNS.exe --self-test
.\.work\build-tests\AGDNS.exe --all-contract-tests
.\.work\build-tests\AGDNS.exe --ui-surfaces
.\.work\build-tests\AGDNS.exe --ui-smoke out.png --states
.\src\.work\build\AGDNS.exe --verify-scripts
.\src\.work\build\AGDNS.exe --self-test               # ожидается отказ, код 3
.\src\tests\run_engine_ps_tests.ps1 -ScratchRoot <новый-каталог>
```

`--ui-surfaces` по умолчанию использует `MemoryClipboard` (буфер обмена хоста не меняется); тестовые команды могут временно писать в ветку `HKCU\Software\AgDnsTest` и очищают её по завершении. В режиме `--ui-smoke <путь.png> --states` проверьте снимки `*_settings_beta.png` (три блока: мастер-переключатель, «Безопасные», «Для опытных»), `*_beta_center.png` и `*_beta_section_1.png`…`*_beta_section_5.png` (где раздел 3 — «Прежние установки» без переключателя расширения и PAC). Проверки охватывают границы разделов, горизонтальную прокрутку и сохранение ввода при навигации. Жёсткий порог размера Release EXE в `test.ps1` и `verify.ps1` — `21 500 000` Б (`~20.5 MiB`, см. `QG-18.5` и [v1.2.5/DECISIONS.md](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5/DECISIONS.md)). Для `--ui-stress`, инъекции DPI и `RELEASE`/`verify.ps1` используйте отдельный интерактивный неадминистративный профиль. Сетевые команды (`--network`, `--benchmark`, `--doctor`) выполняют read-only проверки в реальной сети.

**Чего нельзя запускать без согласованного стенда и бэкапа сети:** `--enable`, `--restore`, `--resolve-conflicts`, `--integration` (с правами администратора), `--patcher-apply`/`--patcher-restore` по реальным путям без `--patcher-test-root`.

## Моки и tripwire (как читать E2E и `ENGINE_PS`)

`run_engine_ps_tests.ps1` устанавливает защитные функции для DnsClient, Firewall, Task Scheduler и реестра. Самопроверка `TRIPWIRE_SELFCHECK` подтверждает перехват пробного вызова NRPT. Она не доказывает, что автоматическая загрузка модуля не заменила другую функцию позднее. Проверяйте происхождение команд после обнаружения модулей. Для PASS необходимы подтверждённая изоляция, успешная самопроверка, exit 0 и маркеры всех наборов, отсутствие неожиданных `TRIPWIRE`/`FAIL` и точное число ожидаемых gaps.

E2E дополнительно снимает baseline системного состояния до и после (`Initialize-HostSafetyBaseline`): NRPT-правила и DoH-регистрации хоста должны остаться неизменными.

## Где смотреть логи

- `src\.work\logs\<Tag>\` — `test-summary.json`, `build_release.txt`, `build_tests.txt`, `self_test.txt`, `all_contracts.txt`, `e2e.txt`, `engine_ps.txt`, `ui*.txt`, `ui_scale_*.txt`, `release_dll_build.txt`.
- Счётчики процессов и фаз движка: переменная окружения `AGDNS_PERF=<файл>` (см. [INTERFACES.md](INTERFACES.md)).

## Добавление проверок

1. Контрактные и модульные проверки C# — в `src/app/OfflineTests*.cs` (`Check(bool, "описание")`), входят в `--self-test` (`OFFLINE_WIRE_PASS`).
2. Сценарные проверки E2E — в `src/tests/t*.ps1` с регистрацией в `run_offline_e2e_tests.ps1`.
3. Проверки PowerShell-движка — в `src/tests/Engine.*.Tests.ps1` с регистрацией в `run_engine_ps_tests.ps1`.
4. Новые проверки не должны ослаблять существующие инварианты (см. [ARCHITECTURE.md](ARCHITECTURE.md#инварианты) и [OWNERSHIP.md](../src/OWNERSHIP.md)).

## Нативный стенд Windows 11

Постоянный стенд описан в [TEST STAND / VM](TEST_STAND.md). Перед проверками UAC, сети Windows или установок Antigravity запустите `tools/Test-Stand.ps1 doctor` из корня проекта. FAST и STANDARD работают без этой проверки и без QEMU.
