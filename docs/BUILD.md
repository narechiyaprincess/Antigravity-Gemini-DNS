# Сборка и проверка

## Окружение

Для сборки требуются Windows x64, Windows PowerShell 5.1 и .NET SDK из полосы `10.0.4xx`. Файл `global.json` задаёт `10.0.402` с `rollForward: "latestPatch"`. Выполните `dotnet --version` из корня исходников. Проекты не содержат прямых `PackageReference`; для self-contained публикации нужны пакеты среды выполнения .NET для `win-x64`, доступные локально или через NuGet. Для запуска готового EXE установка .NET SDK не требуется.

## Сборка продукта

Из корня дерева исходников выполните в PowerShell:

```powershell
.\src\app\Build.ps1
.\src\.work\build\AGDNS.exe --version | Out-Host
.\src\.work\build\AGDNS.exe --verify-scripts | Out-Host
```

Ожидаемый результат для 1.2.5.1 — строка `1.2.5.1` и `"Verified": true` в JSON. В 1.2.5.1 используйте стабильную версию без суффикса. [Локальные эксперименты](BETA_AND_UPDATES_GUIDE.md) включаются в Настройках. Конвейер `Out-Host` позволяет дождаться завершения GUI-процесса и получить его вывод. Скрипт публикует `Release`, `win-x64`, `PublishSingleFile=true`, `PublishTrimmed=true`, `TrimMode=full` (с корневым сохранением сборки приложения, без `Microsoft.CSharp`/DLR и `System.Xml.Linq`, с удалением осиротевших спутниковых ресурсов после тримминга), селективным `PublishReadyToRun=true` (`PublishReadyToRunComposite=false`, R2R только для `System.Private.CoreLib`, `AGDNS`, `System.Text.Json` и `System.Console`), `SatelliteResourceLanguages=en;ru` и встраивает PowerShell-движок, каталог `profiles.json` и встроенный шрифт `AGDNS Sans` (SIL OFL 1.1) в ресурсы сборки. Бюджет размера Release EXE для `1.2.5.1` — `≤ 21 500 000` Б (`~20.5 MiB`, обоснование и замеры старта — в `docs/v1.2.5/DECISIONS.md`). Историческая декомпозиция веса, матрица сборок и верификация регрессий вынесены в [BUILD_FOOTPRINT_AUDIT.md](BUILD_FOOTPRINT_AUDIT.md), [BUILD_OPTIMIZATION_REPORT.md](BUILD_OPTIMIZATION_REPORT.md) и [BUILD_REGRESSION_REPORT.md](BUILD_REGRESSION_REPORT.md).

Файл `.gitattributes` закрепляет окончания строк входных файлов. Git хранит девять файлов со смешанными окончаниями побайтово. Не запускайте массовую нормализацию перед сравнением манифестов.

Для проверки воспроизводимости соберите две чистые копии одного снимка в разных путях с той же версией SDK и runtime packs и сравните `Get-FileHash -Algorithm SHA256` обоих EXE (`Build.ps1` задаёт `Deterministic=true` и `PathMap`). Метаданные ZIP (временные метки записей) могут различаться, но встроенный `AGDNS.exe` должен совпадать побайтово.

## Упаковка

Для локального комплекта укажите новый каталог. Здесь используется результат команды сборки выше. Для приёмки подставьте в `$exe` путь из `src/.work/logs/<тег-STANDARD>/release/` и сверьте хеш с `test-summary.json`. Правка корневого README меняет манифест исходников.

```powershell
$exe = '.\src\.work\build\AGDNS.exe'
$out = '.\dist\AGDNS-1.2.5.1-' + (Get-Date -Format yyyyMMdd-HHmmss)
$src = "$out\AGDNS-1.2.5.1-src.zip"
$zip = "$out\AGDNS-1.2.5.1-win-x64.zip"
.\src\tools\package-source.ps1 -OutputPath $src
.\src\app\Package.ps1 -ExePath $exe -OutputDirectory $out -ReadmePath .\README.md -SourceZipPath $src -ExpectedVersion 1.2.5.1
.\tools\Write-SourceManifest.ps1 -Destination "$out\source-manifest.json"
.\src\tools\Validate-Package.ps1 -ZipPath $zip -SumsPath "$out\SHA256SUMS.txt" -ExpectedExeSha256 (Get-FileHash $exe).Hash -SourceZipPath $src -ExpectedVersion 1.2.5.1 -SourceManifestPath "$out\source-manifest.json" -StrictReleaseSet
```

При передаче `-SourceZipPath` скрипт `Package.ps1` записывает в `SHA256SUMS.txt` ровно две строки (для `AGDNS-1.2.5.1-win-x64.zip` и `AGDNS-1.2.5.1-src.zip`) с независимой проверкой хеша внутреннего `AGDNS.exe`; без `-SourceZipPath` — одну строку для portable ZIP. Локальный комплект 1.2.5.1 состоит из portable ZIP (EXE, `README.md`, MIT `LICENSE` и 5 notice-файлов из `docs/licenses/`: `AGDNS-SANS-OFL.txt` и 4 Microsoft .NET notices), source ZIP и `SHA256SUMS.txt`. Скрипт `src/tools/package-release.ps1` отвечает за локальную замену бинарника/ярлыка, а portable ZIP создаёт `src/app/Package.ps1`. Сборка из зафиксированного коммита и повторная сборка из unpacked source ZIP обязаны дать побайтово одинаковый EXE при одинаковых SDK и runtime packs. [Семантическое версионирование](https://semver.org/spec/v2.0.0.html) · [global.json и roll-forward](https://learn.microsoft.com/en-us/dotnet/core/tools/global-json).

Текущий source ZIP содержит выборку из 13 документов `docs/`, указанную в `$publicDocs` скрипта упаковки (включая [BETA_AND_UPDATES_GUIDE.md](BETA_AND_UPDATES_GUIDE.md) и [RELEASE_SIGNING_GUIDE.md](RELEASE_SIGNING_GUIDE.md)), а не весь документационный комплект: `INDEX.md`, `PRODUCT_QUALITY_GUIDELINES.md` и `docs/v1.2.2/` в него не включаются. Строгая проверка (`-StrictReleaseSet`) дополнительно требует независимый SHA EXE из сборки, пару имён одной версии, содержательные README/лицензии, сверку source ZIP с манифестом `Write-SourceManifest.ps1` по именам и хешам (включая упакованные документы вне манифеста) и разрешение относительных Markdown-ссылок внутри обоих ZIP; ссылки на неупакованные материалы в документах заданы абсолютными GitHub-URL. Архив не заменяет комплект спецификации 1.2.2. Порядок проверки контрольных сумм `SHA256SUMS.txt`, подписания Git-тегов (OpenSSH / GPG), GitHub Artifact Attestations и статус цифровой подписи Authenticode описаны в [RELEASE_SIGNING_GUIDE.md](RELEASE_SIGNING_GUIDE.md).

## Проверки

Перед самотестами проверьте [изоляцию профиля](TESTING.md). Для тестового EXE нужен одноразовый неадминистративный профиль.

- `src\tests\Build-Tests.ps1` собирает отдельный тестовый EXE (`-OutputDirectory` позволяет держать его отдельно от продукта). Публичный Release EXE возвращает код `3` на `--self-test`, `--conflict-resolution-test`, `--patcher-self-test` и `--broker-status`.
- `src\tools\test.ps1 -Mode FAST` и `src\tools\test.ps1 -Mode STANDARD` запускают офлайн-проверки (сборка, `--self-test`, `NO_TEST_STAND`, контракты, `Engine.ps1` под tripwire, UI smoke/DPI, offline E2E) в неповышенном одноразовом профиле после проверки отсутствия тестового HKCU-ключа по [TESTING.md](TESTING.md).
- Полный `src\tools\verify.ps1` требует изолированного неадминистративного интерактивного профиля (`-Tag`, `-DisposableProfileSid`, `-OwnerProfileSid`) и отсутствия ветки `HKCU:\Software\AgDnsTest`. Прогон с `-NoBuild` или `-ExeOverride` даёт статус `TESTS_PASS_SOURCE_UNPROVEN`.
- Подключение с UAC, реальная смена маршрута, восстановление сетевого состояния и ручной переход с 1.1.0 проверяются отдельно по [сценарию полевой проверки](NETWORK_COMPATIBILITY_FIELD_TEST.md) с сетевым снимком до и после.
