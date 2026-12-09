# TEST STAND / VM

## Новый стенд

Владелец 6 декабря 2026 года разрешил создание одной замены утраченной VM. Регистрация версии 2 поддерживает новый UUID и самостоятельный QCOW2. При эксплуатации используется QEMU 11.1.4, WHPX, UEFI, 4 vCPU, 8 ГиБ RAM и один динамический диск 96 ГиБ. Гостевой выпуск — Windows 11 IoT Enterprise LTSC 2024 Evaluation x64. Он допускает локальные профили и работу в выбранной конфигурации без TPM. [Требования Microsoft](https://learn.microsoft.com/en-us/windows/iot/iot-enterprise/hardware/system_requirements)

Из корня проекта (Windows PowerShell 5.1 или PowerShell 7; QMP-команды при запуске из PowerShell 5.1 автоматически делегируются в `pwsh.exe`):

```powershell
& .\tools\Test-Stand.ps1 doctor
& .\tools\Test-Stand.ps1 check
& .\tools\Test-Stand.ps1 start                   # по умолчанию Isolated (без сети)
& .\tools\Test-Stand.ps1 start -Headless -Nat    # фоновый запуск с изолированным QEMU user-NAT
& .\tools\Test-Stand.ps1 wait-ready -TimeoutSeconds 180
& .\tools\Test-Stand.ps1 status
& .\tools\Test-Stand.ps1 screen -Png             # снимок экрана (PPM + встроенная конвертация в PNG)
& .\tools\Test-Stand.ps1 link-down               # QMP set_link guestnet0 down (только при -Nat, для VS-23)
& .\tools\Test-Stand.ps1 link-up                 # QMP set_link guestnet0 up
& .\tools\Test-Stand.ps1 restart -Headless       # штатный ACPI stop -> qemu-img check -> холодный start
& .\tools\Test-Stand.ps1 stop                    # штатный ACPI shutdown (exit 0)
```

Для контроля изоляции хоста до и после кампании:

```powershell
& .\tools\Test-Stand.ps1 host-snapshot -SnapshotPath "$env:LOCALAPPDATA\AGDNS\TestStand\evidence\host-before.json"
& .\tools\Test-Stand.ps1 verify-host -BaselinePath "$env:LOCALAPPDATA\AGDNS\TestStand\evidence\host-before.json" -SnapshotPath "$env:LOCALAPPDATA\AGDNS\TestStand\evidence\host-after.json"
```

`start` по умолчанию запускает гостя без сетевого адаптера (`-nic none`). Флаг `-Nat` подключает пользовательский NAT QEMU (`-nic user,model=e1000,id=guestnet0`) без bridge и проброса портов; `-SeedMedia <iso>` монтирует только читаемый ISO из каталога стенда. `stop` отправляет ACPI `system_powerdown` и ждёт завершения именно зарегистрированного экземпляра QEMU (проверка PID, StartTicks, локального QMP-сокета и UUID). `check` выполняет офлайн-проверку `qemu-img check -f qcow2` по всей цепочке. `wait-ready` ожидает маркер `AGDNS_GUEST_READY` на последовательном порту `COM1` (`guest-serial.log`). `doctor` проверяет версии QEMU/`qemu-img`, целостность цепочки и наличие квитанции `installation-complete.json`.

Если Windows запрашивает перезапуск (`shutdown /r`), флаг QEMU `-no-reboot` завершает процесс чисто с кодом 0 без зависания WHPX/UEFI. После этого выполните `check` (по желанию) и холодный `start` (или используйте `restart` для управляемого холодного перезапуска). [Отчёт QEMU о перезапуске WHPX/UEFI](https://gitlab.com/qemu-project/qemu/-/work_items/2402)

В NVRAM OVMF (`uefi-vars.fd`) и параметрах дисплея Windows 11 зафиксировано разрешение `1920×1440` (100% масштаб) и отключено гашение экрана (`monitor-timeout-ac 0`), чтобы HiDPI-проверки `COMPACT_DESIGN` (вплоть до 192 DPI / `1128 px` по высоте) выполнялись без принудительного ограничения `Form.MinimumSize` со стороны WinForms на коротком экране.

## Подтверждённые результаты прогонов (2026-12-07, AGDNS 1.2.2 финальный RC, UUID `2bf68517-f52e-4ed7-9273-2d6ab13b1ea3`)

- **Гость и среда:** Windows 11 IoT Enterprise LTSC Evaluation x64 build `26100.1742`, стандартный профиль `AgdnsTest` (`S-1-5-21-271006357-749171165-1529438558-1000`, `admin=false`, `EnableLUA=1`), отдельный администратор `LabAdmin` (`S-1-5-21-271006357-749171165-1529438558-1001`).
- **Гостевой офлайн `RELEASE` (`guest-release-20261207T174137`, `Isolated`, без `-Publish`):** **PASS** (**27/27** проверок `gate-result.json`, `SourceStable=true`, `ArtifactsStable=true`, `FreshBuild=true`, `1 347 908 мс`). `SELF_TEST`: **3 819/3 819 PASS** (`0 failures`), `E2E`: **437/437 PASS**, `ENGINE_PS`: **761/761 PASS**, `UI_STRESS`: **PASS**, все 10 `UI_SCALE` (96–192 DPI RU/EN, включая исправленный `DarkVScrollBar` на `1920×1440 @ 192 DPI`): **PASS**, `EMPTYDIR`, `ALL_CONTRACTS_BOUNDARY`, `REGISTRY_STAND_HELPER` и 4× `exit=3` отказа: **PASS**. Детерминированный Release EXE: **`19 667 890` байт**, SHA-256 **`F4717255F9CD8F2940A21FEC9864A7487B9C5F339B3307D215C0A18BD76F638D`** (побайтово идентичен обеим хостовым сборкам из рабочего дерева и `src.zip`). Квитанции сохранены в `%LOCALAPPDATA%\AGDNS\TestStand\evidence\guest-release-pass-20261207-final\`.
- **Нативная кампания (`VS-21`, `VS-22`, `VS-23`, `-Nat`, реальный UAC Secure Desktop на точном Release EXE `F4717255...`):**
  - **VS-21:** **PASS** — реальная отмена UAC (`1223` / `UAC_CANCELLED`, 0 дрейфа), отказ без `--trust-proxy` (`TRUST_DECISION_REQUIRED`, 0 дрейфа), `--enable --trust-proxy --profile free.pereval.top` (`Exit=0`, `DoctorExit=0`, `LocalNrpt=2`, `DoH=13`, реальный системный резолв `daily-cloudcode-pa.googleapis.com -> 162.35.51.217`), переключение `--profile dns.bezmezhau.com` (`Exit=0`), `--restore` (побайтовый паритет с baseline), `--resolve-conflicts --alt-hosts` + `--rollback-conflicts` (`EnableExit=0`, `RollbackExit=0`, `CONFLICT_ROLLBACK_DONE`, `HostsRestored=true`), защищённый `Program Files` Zapret apply + rollback + контролируемый отказ `ZAPRET_INSTALLATION_UNVERIFIED` для `S-1-5-32-545` (`UserAclBlocked=true`, `ApplyExit=0`, `ForeignKept=true`, `RollbackExact=true`, `RefusalOk=true`).
  - **VS-23:** **PASS** — активный мост (`free.pereval.top`, `EnableExit=0`) -> хостовый QMP `link-down` (`Ethernet Disconnected`, `DoctorDownExit=1`) -> `link-up` (`Reconnected=true`, `DoctorUpExit=0`, резолв `162.35.51.217` восстановлен) -> штатный `--restore` с подтверждённым возвратом к baseline (`LocalNrpt=0`, `DoH=12`, побайтовый паритет всех хешей, `NoSystemDrift=true`).
  - **VS-22:** **PASS (4/4)** — same-user portable single-instance IPC (два пути, 1 окно, 2-й процесс `Exit=0`), отказ при несовпадении SID (`Exit=3`, `TaskCount=0`), полный цикл `ElevatedStartup` под `LabAdmin` (elevated single-instance IPC, enable, stale copy, отмена `1223`, обновление по согласию, disable), twin-copy UAC-патч/откат `agy.exe` (`PfAclBlocked=true`, отмена `1223` без изменений, apply синхронно патчит обе копии до `2DEF8AFF...`, restore возвращает обе к `0ED71541...`).
  - **Артефакты и чистота стенда:** `%LOCALAPPDATA%\AGDNS\TestStand\evidence\guest-native-campaign-20261207-v2\` и `guest-native-campaign-20261207-final\` (включая `post-restore-baseline-summary.json`, `NoSystemDrift=true`), штатный `GUEST_SHUTDOWN_COMPLETE` и `OFFLINE_IMAGE_CHECK_PASSED` (`0 errors` на `guest.qcow2`).
  - **Изоляция хоста:** `Test-Stand.ps1 verify-host` подтвердил **`HOST_ISOLATION_VERIFIED`** (`AllUnchanged=true`, `DriftedFields=[]` по всем 11 срезам хоста, `host-before-20261207-final.json` → `host-after-20261207-final.json`).
  - **Вне скоупа / политика владельца:** нативная проверка Windows 10 не запускалась по явному запрету владельца (покрыта офлайн-тестами); интерактивный вход в реальные Google OAuth аккаунты Antigravity остаётся вне скоупа автоматического стенда.

## Подтверждённые результаты прогонов (2026-12-06, UUID `2bf68517-f52e-4ed7-9273-2d6ab13b1ea3`)

- **Гость и среда:** Windows 11 IoT Enterprise LTSC Evaluation x64 build `26100.1742` (активирована до `2027-03-06`), стандартный профиль `AgdnsTest` (`S-1-5-21-271006357-749171165-1529438558-1000`, `admin=false`, `EnableLUA=1`, совпадение SID с Explorer), отдельный администратор `LabAdmin` (`S-1-5-21-271006357-749171165-1529438558-1001`, пароль запечатан хостовым DPAPI в `%LOCALAPPDATA%\AGDNS\TestStand\guest-admin.dpapi`).
- **Гостевой офлайн `RELEASE` (`guest-release-20261206T161544`, `Isolated`, без `-Publish`):** **PASS** (25/25 проверок `gate-result.json`, `SourceStable=true`, `ArtifactsStable=true`). `SELF_TEST`: **3,736/3,736 PASS** (`0 failures`), `UI_STRESS_PASS`, `ALL_CONTRACTS_BOUNDARY` (`NO_TEST_STAND` + `COMPACT_DESIGN` 96–192 DPI RU/EN): **PASS**, все 10 `UI_SCALE`: **PASS**, `E2E`: **437/437 PASS**, `ENGINE_PS`: **PASS**. Детерминированный Release EXE: `19,381,320` байт, SHA-256 `4059C70178C1A6E8C09761B3D5708AAF681A13828187EC1CC04F5B5BA2AC95B3`. Артефакты извлечены с проверкой SHA-256 в `%LOCALAPPDATA%\AGDNS\TestStand\evidence\guest-release-pass-20261206\`.
- **Нативная кампания (`VS-21`, `VS-22`, `VS-23`, `-Nat`, реальный UAC Secure Desktop на точном Release EXE `4059C701...`):**
  - **VS-21:** **PASS** — реальная отмена UAC (`1223` / `UAC_CANCELLED`, 0 дрейфа), отказ без `--trust-proxy` (`TRUST_DECISION_REQUIRED`, 0 дрейфа), `--enable --trust-proxy --profile dns.malw.link` (`Active=true`, `LocalNrpt=2`, `DoH=14`, `DoctorExit=0`, реальный системный резолв `daily-cloudcode-pa.googleapis.com -> 48.102.233.174`), переключение `--profile dns.bezmezhau.com` (`Exit=0`), `--restore` (побайтовое совпадение SHA-256 LocalNrpt/EffectiveNrpt/DoH/InterfaceDns/hosts/Firewall с базой), `--resolve-conflicts --alt-hosts` + `--rollback-conflicts` (маркер `# AGDNS_ALT_HOSTS_BEGIN` и точный откат `hosts`), защищённый `Program Files` Zapret apply + rollback + контролируемый отказ `ZAPRET_INSTALLATION_UNVERIFIED` при ослаблении ACL для `S-1-5-32-545`.
  - **VS-23:** **PASS** — активный мост -> хостовый QMP `link-down` (`Ethernet Disconnected`, `DoctorExit=1`) -> `link-up` (`Reconnected=true`, `DoctorExit=0`, резолв `48.102.233.174` восстановлен) -> `--restore` (0 дрейфа).
  - **VS-22:** **PASS** — same-user portable single-instance IPC (два разных пути, 1 окно, 2-й процесс `Exit=0`), отказ при несовпадении SID (`AgdnsTest` -> `LabAdmin`, `Exit=3` `AccountMismatch`, 0 задач), полный цикл `ElevatedStartup` под `LabAdmin` (elevated single-instance IPC, enable, обнаружение устаревшей защищённой копии, отмена `1223` с сохранением копии, обновление по согласию, disable), twin-copy UAC-патч/откат `agy.exe` (`%LOCALAPPDATA%\agy\agy.exe` + защищённая `C:\Program Files\Antigravity\bin\agy.exe`: отмена UAC `1223` без изменений, apply синхронно патчит обе копии до `2DEF8AFF...`, restore побайтово возвращает обе к `0ED71541...`).
  - **Чистота гостя:** `NoSystemDrift=true`, все 9 сетевых аудитов (`audit-before` .. `audit-vs23-restored`) и сводки сохранены в `%LOCALAPPDATA%\AGDNS\TestStand\evidence\guest-native-campaign-20261206\` и `guest-native-run1-20261206\`.
  - **Вне скоупа / BLOCKED:** интерактивный вход пользователя в реальные приложения Antigravity IDE / CLI (Google OAuth) не выполнялся — ячейки реального клиентского входа остаются `BLOCKED` (как предусмотрено регламентом).
- **Стабильность ВМ:** подтверждены многократные холодные старты, штатные ACPI `stop`, управляемый `restart` (`COLD_RESTARTED`), реальный гостевой `shutdown /r /t 0` с чистым выходом по `-no-reboot` без зависания WHPX и последующим холодным стартом с `qemu-img check` (`0 errors`).
- **Изоляция хоста:** `Test-Stand.ps1 verify-host` подтвердил `HOST_ISOLATION_VERIFIED` — все 11 срезов основной Windows (`LocalNrpt`, `EffectiveNrpt`, `DoH`, `InterfaceDns`, `HostsSha256`, `FirewallAgdns`, `ProxyWinHttp`, `ProxyInet`, `ProxyEnv`, `DefaultRoutes`, `Adapters`) остались `UNCHANGED` (`evidence\host-isolation-final-20261206.json`).

## Повторное использование стенда для новых версий AGDNS

1. Проверьте состояние стенда и снимите базовый снимок хоста:
   ```powershell
   & .\tools\Test-Stand.ps1 doctor
   & .\tools\Test-Stand.ps1 check
   & .\tools\Test-Stand.ps1 host-snapshot -SnapshotPath "$env:LOCALAPPDATA\AGDNS\TestStand\evidence\host-before.json"
   ```
2. Подготовьте офлайн-ISO с новым исходным кодом (перепакуйте `source.zip` через `src\tools\package-source.ps1` во временный файл, затем соберите ISO через `D:\AGDNS-TestStand\media\make-offline-test-media.py`).
3. Выполните офлайн `RELEASE` в изолированной ВМ (без сети):
   ```powershell
   & .\tools\Test-Stand.ps1 start -Headless -SeedMedia 'D:\AGDNS-TestStand\media\guest-offline-tests.iso'
   & .\tools\Test-Stand.ps1 wait-ready -TimeoutSeconds 180
   # Внутри гостя (или через D:\AGDNS-TestStand\Send-LabKeys.ps1): запустить E:\RunRelease.ps1
   # После AGDNS_RELEASE_TERMINAL (exit=0) извлеките артефакты через D:\AGDNS-TestStand\Extract-LabArtifacts.ps1
   & .\tools\Test-Stand.ps1 stop
   ```
4. Выполните нативную кампанию `VS-21/22/23` с реальным UAC и NAT:
   ```powershell
   & .\tools\Test-Stand.ps1 start -Headless -Nat -SeedMedia 'D:\AGDNS-TestStand\media\guest-native-campaign.iso'
   & .\tools\Test-Stand.ps1 wait-ready -TimeoutSeconds 180
   # Запустите в pwsh: D:\AGDNS-TestStand\Watch-LabNativeCampaign.ps1 -SerialLog <RunDirectory>\guest-serial.log
   # Запустите внутри гостя E:\RunNativeSuite.ps1
   # После AGDNS_NATIVE_TERMINAL извлеките аудиты через Extract-LabArtifacts.ps1
   & .\tools\Test-Stand.ps1 stop
   & .\tools\Test-Stand.ps1 check
   ```
5. Подтвердите отсутствие влияния на хост:
   ```powershell
   & .\tools\Test-Stand.ps1 verify-host -BaselinePath "$env:LOCALAPPDATA\AGDNS\TestStand\evidence\host-before.json"
   ```

## Диагностика утраченного стенда

6 декабря 2026 года диагностика вернула **BLOCKED**. Идентификатор существующей машины установлен по Git-истории и журналам стенда `4351bb66-def4-4c67-a172-5225b7db3b1a`. Историческая конфигурация использовала Windows 11 Enterprise Evaluation x64, QEMU 11.1.3, WHPX, 4 vCPU, 4096 MiB RAM и UEFI. Два холодных запуска подтверждены историческим отчётом `S8_RUNTIME_2026-11-15.md` из Git. Последний рабочий дочерний образ и его NVRAM сейчас недоступны для проверки.

| Точка поиска | Состояние 6 декабря |
|---|---|
| Прежние каталоги S8 runtime, S8-PROVISION, NATIVE-RC r8 в `.work` | Отсутствуют |
| Копия `AGDNA-CLEANUP-20261124\preserve\chain` | База и замороженный родитель указаны в журнале `DiskAudit/STORAGE_MAP.csv`. Оба файла и каталог отсутствуют |
| Доступные файлы подключённых томов C:, D:, E: | Релевантных образов не найдено. Android Emulator содержит отдельный QEMU |
| Корзина и архив проекта в ней | Папка `vm-test-app` пуста. В проектном RAR нет образа и runtime |
| VSS, Windows Backup и NTFS | Повышенная проверка не нашла теневых копий C: и D: или архива Windows Backup. В `found.*` нет подходящих файлов. D: Healthy, dirty flag снят, USN journal неактивен. Проверка MFT обоих томов не нашла доступных данных QCOW2 старого стенда. На D: сохранились удалённые записи базы и замороженного overlay, обе без основного потока данных |

Записи об удалении описывают состояние найденных записей NTFS. Причина удаления и событие, которое его вызвало, не подтверждены. В исторических источниках база имеет размер 20 439 236 608 байт, замороженный S8-PROVISION — 5 800 853 504 байта и SHA-256 `30625B82BDC5303D26249C7D1A61988761582EF715CA2CC6E73040A577936E09`. База и этот overlay использовались как родители. Для загрузки нужен существующий рабочий дочерний диск, вся его цепочка и соответствующая рабочая NVRAM.

## Диагностика и восстановление регистрации

Из корня проекта в обычном PowerShell:

```powershell
& .\tools\Test-Stand.ps1 status
& .\tools\Test-Stand.ps1 doctor
```

`status` проверяет локальную регистрацию и обязательные файлы, также показывает PID процессов QEMU. `doctor` дополнительно проверяет версии QEMU и `qemu-img`, открывает зарегистрированную цепочку через `qemu-img info --output=json --backing-chain -f qcow2` и возвращает форматы, порядок файлов и доступные внутренние snapshots. При блокировке команда возвращает код 2 и причины в JSON. Статус `OFFLINE_CHAIN_VERIFIED` подтверждает только чтение указанной цепочки. Проверки загрузки Windows и целостности содержимого тома отдельны.

Машинная запись хранится в `%LOCALAPPDATA%\AGDNS\TestStand\stand.json`. Поля версии 2: `Schema` (2), `Id` (зарегистрированный UUID), `StorageRoot` (постоянный каталог вне репозитория), `Qemu`, `QemuImg`, `Firmware`, `Nvram`, `Chain` (абсолютные пути от рабочего диска до базы), `Network` (`Isolated` или `Nat`), `Accelerator`, `CpuCount` и `MemoryMiB`. Используйте абсолютные локальные пути и доверенный runtime. Версия 1 доступна для чтения исторической цепочки.

```powershell
& .\tools\Test-Stand.ps1 register -FromReceipt <локальный-JSON-восстановления>
& .\tools\Test-Stand.ps1 doctor
```

Регистрация выполняется после проверки ссылок, фиксирует UTC и результат, а при наличии записи останавливается. При восстановлении прежней машины сначала сверяют параметры контроллера диска, прошивки и CPU по квитанциям. Родительские файлы и snapshots сохраняют. Для утверждённого сетевого теста используется пользовательский NAT QEMU без bridge и проброса портов.

## Офлайн и нативные прогоны

| Сценарий | Среда и допуск | Доказательства |
|---|---|---|
| FAST / STANDARD, компиляция, контракты, упаковка | Хост, обычный пользователь, без VM | Итог раннера, manifest и SHA |
| RELEASE, `verify.ps1`, `--ui-stress` | Интерактивный отдельный стандартный профиль Win11, его Explorer и .NET SDK по `global.json`. RELEASE сам вызывает verify и UI stress | `test-summary.json`, `gate-result.json`, `ui_stress.txt` и `.process.json`, SHA точного EXE |
| VS-21 | Гость, видимый запрос UAC, NAT по сценарию. Реальные Enable/Verify/Switch/Restore, ALT и защищённые конфликты | Снимки DNS/DoH/NRPT, hosts, Firewall, proxy, маршрутов до и после. Квитанции и возврат к исходному состоянию |
| VS-22 | Standard/elevated в госте, два SID и оба порядка запуска, реальный UAC, portable и устаревшая защищённая копия, двойной fixture-патч | Процессы и задача планировщика, владелец, хеши до и после, журнал восстановления |
| VS-23 | Гость на согласованной сети с NAT, реальное переподключение | Наблюдаемый переход, коды результата и снимки сети до и после |
| Antigravity IDE и CLI | Гость, официальный установщик Windows x64, затем `agy --version` в новом терминале. При необходимости владелец входит в Google интерактивно | Версии, фактические пути, скан и dry-run, затем подтверждённые изменения и откат. Без гостевого входа функциональные ячейки остаются BLOCKED |

Команда проверки готовности на хосте `src\tools\Prepare-NativeCampaign.ps1 -ExePath <проверяемый-Release-EXE> -OwnerApprovedVmStand` использует общую диагностику. Её успех подтверждает предварительные условия. Реальные сценарии описаны в [полевом регламенте](NETWORK_COMPATIBILITY_FIELD_TEST.md) и [VS-21–VS-23](v1.2.2/ROADMAP_AND_ACCEPTANCE.md). В госте с отдельным профилем используйте `src\tools\test.ps1 -Mode RELEASE -DisposableProfileSid <SID-гостевого-профиля> -OwnerProfileSid <другой-реальный-SID>` без `-Publish`. Сохраняйте журналы из `src/.work/logs` вне гостя в локальной папке evidence без токенов, cookie, профилей и паролей. Для установки используйте [Antigravity IDE](https://antigravity.google/download?os=windows) и [официальный CLI-гайд](https://antigravity.google/docs/cli/tutorial/).

Для утраченного стенда эти проверки остались заблокированы. Результаты замены фиксируются отдельно по UUID, точным файлам, квитанциям запуска и результатам гостевых прогонов.

## Сохранность

- Один существующий стенд на томе `D:\AGDNS-TestStand` (тяжёлые образы и runtime не размещаются на `C:`). Его диски, сохранённые состояния, NVRAM, маркер `README-DO-NOT-DELETE.txt` и локальная регистрация (`%LOCALAPPDATA%\AGDNS\TestStand\stand.json`, `guest-admin.dpapi`) хранятся вне дерева исходников. Код прошивки `edk2-x86_64-code.fd` защищён атрибутом `ReadOnly`. Родителей и snapshots сохраняйте в исходном виде.
- `Assert-TestStandSafeStorage` в `tools\TestStand.Paths.ps1` запрещает размещение каталога стенда внутри репозитория и системных кэшей (`%TEMP%`, `%TMP%`, `C:\Windows\Temp`).
- `tools\freeze-cleanup.ps1` ограничен каталогами из явного списка. Общая проверка (`Test-TestStandAssetName`, `Assert-TestStandCleanTarget`) отклоняет пересечение с зарегистрированными путями, неразбираемую запись, reparse points и обнаруженные VM-артефакты (`*.qcow2`, `*.img`, `*.fd`, `*.dpapi`, `running.json`, `installation-complete.json` и др.). Сценарии защиты проверяются в `src\tests\FreezeCleanup.Tests.ps1`.
- `.work` целиком не очищается. Build и verify убирают только свои временные каталоги. Старые пути в Git-истории служат для идентификации и диагностики.
- `.gitignore` исключает `*.dpapi`, `*.ppm`, `running.json`, `installation-complete.json` и локальные каталоги стенда.
- Source Package (`src\tools\package-source.ps1`) включает этот документ и код инструментов и отказывается архивировать распознанные диски, NVRAM, DPAPI-секреты и локальные данные VM. Release ZIP использует отдельный фиксированный состав. Для новых скриптов cleanup или packaging сохраняйте эти границы.
