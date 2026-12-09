# Тесты и проверки

Офлайн-набор проверяет логику DNS-моста, UI, каталога профилей, механизма обновлений и патчера с моками и tripwire без изменения системной конфигурации. Реальные UAC/NRPT/DoH-мутации выполняются отдельно на подготовленном стенде с сетевым снимком до и после.

## Уровни доказательств

L1 — статические контракты и состав. L2 — изолированное поведение. L3 — межмодульные, ACL и API-контракты. L4 — мок-интеграция, off-screen UI и автономные проверки кандидата. L5 — реальный Windows на согласованном стенде. L6 — реальные сетевые сценарии. Полная матрица версии 1.2.2 ведётся в `docs/v1.2.2/ROADMAP_AND_ACCEPTANCE.md`. Строгий `verify.ps1` работает в L1–L4. Native readiness проверяет пригодность стенда. Пройденный L5 требует собственного протокола с хешем EXE и квитанциями before/after.

## Режимы единого раннера (`src/tools/test.ps1`)

- `FAST`: `BUILD_TESTS` + `SELF_TEST` + статические `OWNERSHIP_DOC`, `SOURCE_MANIFEST`, `FREEZE_CLEANUP`. SELF_TEST использует временные HKCU fixtures.
- `STANDARD`: все шаги `FAST` + `BUILD_RELEASE` + `BUILD_RELEASE_DLL` (`NO_TEST_STAND`) + `ALL_CONTRACTS` + `REGISTRY_STAND` + `ENGINE_PS` + `GATE_EVIDENCE` + `GATE_WRAPPER` + `TOOLING_TESTS` + `UI_SMOKE` + `UI_SMOKE_STATES` + `UI_SURFACES` + 10× `UI_SCALE` (RU/EN при 96/120/144/168/192 DPI) + дедуплицированный `E2E_OFFLINE` (`AGDNS_SKIP_UI_STRESS=1`).
- `RELEASE`: запускает `src/tools/verify.ps1 -Tag <Tag>-verify` (включая `EMPTYDIR`, `--ui-stress` и проверку disposable profile), пробрасывает `-NoBuild`, `-DisposableProfileSid`, `-OwnerProfileSid` и опционально `-Publish`.
- `EXTENDED`: `RELEASE` + мутационное тестирование (`python src/tools/mutate.py <MutantSpec>` при переданном `-MutantSpec`, иначе синтаксическая проверка `py_compile`).

Перед FAST/STANDARD проверьте из вызывающего процесса, что `HKCU:\Software\AgDnsTest` отсутствует, и используйте одноразовый неадминистративный профиль. В 1.2.2 (`F-028` / `IMP-14`) `finally` не удаляет предварительно существовавший ключ при отказе preflight (покрыто regression-тестом).

`verify.ps1` в режиме строгого допуска требует SID одноразовой сессии и отличный SID владельца, неповышенный PowerShell и Explorer одноразового профиля. Совпадающие hash и свежий `gate-result.json` со статусом `PASS` подтверждают exact-source verification. Exit 0 с `TESTS_PASS_SOURCE_UNPROVEN` оставляет этот гейт открытым. Ключ `-Publish` меняет локальный путь EXE и ярлык; обычная верификация его не требует.

## Офлайн-команды

FAST/STANDARD сохраняют EXE в `src\.work\logs\<Tag>\tests\` и (для STANDARD) `release\`. Пути `.work\build-tests\` и `src\.work\build\` в примерах ниже относятся к отдельным запускам `src\tests\Build-Tests.ps1` и `src\app\Build.ps1` с их стандартными выходами, а не к результату только что выполненного единого раннера; не подменяйте текущий кандидат старым EXE из этих папок.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode FAST
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD
.\.work\build-tests\AntigravityGeminiDns.exe --self-test
.\.work\build-tests\AntigravityGeminiDns.exe --all-contract-tests
.\.work\build-tests\AntigravityGeminiDns.exe --ui-surfaces
.\.work\build-tests\AntigravityGeminiDns.exe --ui-smoke out.png --states
.\src\.work\build\AntigravityGeminiDns.exe --verify-scripts
.\src\.work\build\AntigravityGeminiDns.exe --self-test               # ожидается отказ, код 3
.\src\tests\run_engine_ps_tests.ps1 -ScratchRoot <новый-каталог>
```

`--ui-surfaces` по умолчанию использует `MemoryClipboard` (буфер обмена хоста не меняется); тестовые команды могут временно писать в ветку `HKCU\Software\AgDnsTest` и очищают её по завершении. Для `--ui-stress`, инъекции DPI и `RELEASE`/`verify.ps1` используйте отдельный интерактивный неадминистративный профиль. Сетевые команды (`--network`, `--benchmark`, `--doctor`) выполняют read-only проверки в реальной сети.

**Чего нельзя запускать без согласованного стенда и бэкапа сети:** `--enable`, `--restore`, `--resolve-conflicts`, `--integration` (с правами администратора), `--patcher-apply`/`--patcher-restore` по реальным путям без `--patcher-test-root`.

## Моки и tripwire (как читать E2E и `ENGINE_PS`)

`run_engine_ps_tests.ps1` устанавливает tripwire поверх сьютов: любая мутирующая команда DnsClient, Firewall, Task Scheduler или реестра, которую сьют не замокал, бросает исключение вместо обращения к системе. Самопроверка (`TRIPWIRE_SELFCHECK`) подтверждает срабатывание на незамоканном вызове. Для PASS необходимы успешная tripwire самопроверка, exit 0 и маркеры всех сьютов, отсутствие неожиданных `TRIPWIRE`/`FAIL` в сьютах и точное число ожидаемых gaps.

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
