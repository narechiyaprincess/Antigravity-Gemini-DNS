# Спецификация доработки AGDNS 1.2.4: Browser Detection, Browser Inject и расширенный каталог Google-доменов

Статус: **Готово к реализации в следующем таске**  
Основано на: [BROWSER_DNS_RESEARCH.md](BROWSER_DNS_RESEARCH.md), [GOOGLE_DOMAINS_CATALOG.md](GOOGLE_DOMAINS_CATALOG.md), [ARCHITECTURE.md](../ARCHITECTURE.md), [OWNERSHIP.md](../../src/OWNERSHIP.md), [PRODUCT_QUALITY_GUIDELINES.md](../PRODUCT_QUALITY_GUIDELINES.md).

---

## 1. Цель и продуктовые критерии приёмки

Сделать так, чтобы при включении опции **«Браузер»** в AGDNS 1.2.4 на Windows 10/11:
1. AGDNS **точно обнаруживал** все популярные браузеры пользователя (**Chrome, Edge, Firefox / Developer Edition / Nightly, Opera, Opera GX, Brave, Yandex Browser**, а также **Vivaldi, Waterfox, Zen, LibreWolf, Floorp, Thorium, Chromium, Arc**) и подсвечивал системный браузер по умолчанию (`UserChoice`).
2. AGDNS **корректно оценивал** реальный обход DNS (устранение бага `BuiltInDnsClientEnabled == 0`, поддержка `dns_over_https.opera.custom_servers`, `CityHash64` для профилей Firefox, `doh-rollout.*`, `network.trr.excluded-domains`, детекция Edge Secure Network / Opera VPN / Brave VPN / Yandex DNSCrypt).
3. AGDNS предоставлял **управляемый, обратимый и безопасный Browser Inject** в один клик (под UAC вместе с подключением моста или из панели выбора браузера):
   - для **Chrome / Edge / Brave / Yandex / Vivaldi / Chromium** — через `HKLM\SOFTWARE\Policies\...` с мгновенным dynamic refresh и чистым удалением при отключении моста;
   - для **Firefox и Gecko-форков** — через `HKLM\SOFTWARE\Policies\Mozilla\Firefox` или `<installDir>\distribution\policies.json` (предпочтительно **Smart Split Mode** через `network.trr.excluded-domains`, чтобы не ломать пользовательский DoH на других сайтах, либо `DNSOverHTTPS\Enabled = 0`), с честным статусом `PendingRestart`, если процесс браузера запущен;
   - для **Opera / Opera GX / Opera Air** — через безопасный атомарный патч `Local State` (строго при закрытой Opera, с SHA-256 бэкапом и откатом) + явная подсказка для запущенной Opera.
4. Все Google / Gemini / AI Studio / Antigravity / NotebookLM / Jules / Flow / DeepMind домены (`.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net`) гарантированно шли через мост.
5. Плитка **«Браузер»** в `ServicePicker` честно отображала:
   - **зелёную галочку (`Verified`)**, когда мост верифицирован (`BridgeVerified`), NRPT-правила Google активны И выбранный/инжектированный браузер подтверждён как `BypassStatus.Follows` (и не ждёт перезапуска);
   - **янтарный индикатор (`Pending` / предупреждение)**, если браузер обходит мост (`Bypasses`), ждёт перезапуска (`PendingRestart`) или активен встроенный VPN браузера;
   - **синий (`Configured`)**, если выбран «Другой / не знаю» или браузер ещё не подтверждён.
6. Полное соблюдение **Visual Design Freeze** (`AGDNS Sans`, палитра, 5 вкладок, композиция «Моста», «Замера» и трея, 96–192 DPI RU/EN) и **обратной совместимости `JC-1`** (`state.json`).

---

## 2. Инварианты безопасности и владения (Ownership Contract)

| Инвариант | Требование |
| --- | --- |
| **BO-01: Никакого MITM / Root CA / перехвата всего трафика** | Запрещено прописывать сторонний DoH-сервер на все сайты браузера (`DnsOverHttpsMode = "secure"` + чужой `Template`) и запрещено устанавливать локальные Root CA или драйверы ядра. |
| **BO-02: Zero Foreign Policy Clobber** | Перед записью в `HKLM\SOFTWARE\Policies\...` или `distribution\policies.json` проверять, не задано ли значение чужой политикой (GPO / MDM / администратор). При наличии чужого конфликтующего значения — fail-closed с кодом `BROWSER_POLICY_FOREIGN_CONFLICT` без перезаписи. |
| **BO-03: Pre-Image Backup + CAS + Atomic Rollback** | Все изменения политик браузеров журналируются в отдельном файле `%ProgramData%\AntigravityDnsUnlocker\browser-policy-backup.json` (машинные ключи реестра и `policies.json`) и `%LOCALAPPDATA%\AntigravityDnsUnlocker\browser-user-backup.json` (Opera `Local State`), под защищённым ACL и `operation.lock` — **без нарушения схемы `state.json` (`JC-1`)**. |
| **BO-04: Симметричный откат при `restore`** | При отключении моста (`--restore`), снятии галочки «Браузер» или явном `--browser-inject-rollback`: удаляются только значения, записанные AGDNS (если текущее значение совпадает с `AppliedValue`), и удаляются пустые подключи, созданные AGDNS (чтобы убрать баннер «Управляется организацией» в Chrome/Edge/Brave/Yandex). |
| **BO-05: Reparse-Point & Size Guard** | Все файловые операции (`Local State`, `policies.json`, бэкапы) проверяют reparse points по пути, ограничение размера (`<= 16 MiB`) и выполняют атомарную запись (`WriteThrough` + `Flush(true)` + `File.Replace`). |
| **BO-06: Opera Safe Closed-Process Check** | `Local State` Opera/Opera GX редактируется **только**, когда нет живых процессов `opera.exe` из этой папки установки; иначе возвращается `BROWSER_RUNNING_CLOSE_REQUIRED` без повреждения профиля. |

---

## 3. План изменений по файлам (Work Breakdown для следующего таска)

### Этап 1. Точная детекция и оценка браузеров (`src/app/Browsers.cs`)

1. **Расширить `BrowserCatalog.List` (с 8 до 14 записей):**
   - `chrome` (Google Chrome) — `Full = true`, `Policy = SOFTWARE\Policies\Google\Chrome`, `Url = chrome://settings/security`
   - `edge` (Microsoft Edge) — `Full = true`, `Policy = SOFTWARE\Policies\Microsoft\Edge`, `Url = edge://settings/privacy/security`
   - `firefox` (Mozilla Firefox + каналы Release / Dev Edition / Nightly / ESR — **не отбрасывать** разные установки, различать по `InstallHash` или `Id` вроде `firefox`, `firefox-dev`, `firefox-nightly`!) — `Full = true`, `Policy = SOFTWARE\Policies\Mozilla\Firefox`
   - `opera` (Opera, путь без `Opera GX` и `Opera Air`) — `Full = true`, `LocalState = Opera Software\Opera Stable\Local State`, `Url = opera://settings/?search=dns`, `SupportsRegistryPolicy = false`
   - `opera-gx` (Opera GX, `PathHint = Opera GX`) — `Full = true`, `LocalState = Opera Software\Opera GX Stable\Local State`, `Url = opera://settings/?search=dns`, `SupportsRegistryPolicy = false`
   - `brave` (Brave) — `Full = true`, `Policy = SOFTWARE\Policies\BraveSoftware\Brave`, `Url = brave://settings/security`
   - `yandex` (Yandex Browser, `PathHint = \Yandex\`) — `Full = true`, `Policy = SOFTWARE\Policies\YandexBrowser`, `Url = browser://settings/security`
   - `vivaldi` (Vivaldi) — `Full = false`, `Policy = SOFTWARE\Policies\Vivaldi`, `Url = vivaldi://settings/privacy/`
   - `waterfox` (Waterfox) — `Family = Firefox`, `FirefoxRoot = Waterfox`, `Url = about:preferences#privacy`
   - `zen` (Zen Browser, `zen.exe`) — `Family = Firefox`, `FirefoxRoot = zen`, `Url = about:preferences#privacy`
   - `librewolf` (LibreWolf, `librewolf.exe`) — `Family = Firefox`, `FirefoxRoot = librewolf`, `Url = about:preferences#privacy`
   - `floorp` (Floorp, `floorp.exe`) — `Family = Firefox`, `Policy = SOFTWARE\Policies\Mozilla\Floorp`, `FirefoxRoot = Floorp`, `Url = about:preferences#privacy`
   - `thorium` (Thorium, `thorium.exe`) — `Family = Chromium`, `LocalState = Thorium\User Data\Local State`, `Policy = SOFTWARE\Policies\Chromium`, `Url = chrome://settings/security`
   - `chromium` (Chromium, `chrome.exe` с `PathHint = \Chromium\`) — `Family = Chromium`, `LocalState = Chromium\User Data\Local State`, `Policy = SOFTWARE\Policies\Chromium`, `Url = chrome://settings/security`
   - `arc` (Arc, `Arc.exe`) — `Family = Chromium`, read-only детекция MSIX `Local State`, `Url = arc://settings/security`

2. **Исправить критический баг `EvaluateChromium`:**
   - **УДАЛИТЬ** ранний `return Follows` при `builtInPolicy == 0` (строка 158) и `builtInEffective == false` (строка 179)!
   - Всегда оценивать `DnsOverHttpsMode` + `DnsOverHttpsTemplates` (сначала Policy, затем `Local State`), передавая `builtInEffective` как метаданные.
   - Для **Opera / Opera GX** читать дополнительно `dns_over_https.opera.custom_servers` наряду с `dns_over_https.templates`!
   - Проверять встроенные VPN браузеров (отдельное поле `BrowserVerdict.BuiltInVpnActive` / код `USER_VPN_ON`):
     - Edge: `Default\Preferences` → `secure_network` / `edge_vpn` (когда активно включён, а не просто `available: true`);
     - Opera / Opera GX: `Preferences` → `freedom.proxy_switcher.enabled == true`.

3. **Исправить `EvaluateFirefox` и `FirefoxProfileDir`:**
   - Реализовать чистую функцию `MozillaInstallHash(string installDir)` (CityHash64 v1.0.0 от UTF-16-LE пути папки `Path.GetDirectoryName(b.Exe)`, uppercase hex) — ~45 строк на C# без внешних зависимостей!
   - Искать `[Install<HASH>]` в `profiles.ini` (и `[<HASH>]` в `installs.ini`), и только при отсутствии совпадения откатываться к `Default=1`.
   - Проверять политики в порядке приоритета:
     1. `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS` (`Enabled`, `ExcludedDomains`) и `SOFTWARE\Policies\Mozilla\Firefox\Preferences` (`network.trr.excluded-domains`);
     2. `<installDir>\distribution\policies.json` (`DNSOverHTTPS` и `Preferences`);
     3. `prefs.js` + `user.js`: `network.trr.mode`, `network.trr.excluded-domains`, `doh-rollout.mode`, `doh-rollout.disable-heuristics`.
   - Если `network.trr.excluded-domains` (из политики или prefs) **покрывает все домены Google из `profiles.json`**, возвращать `BypassStatus.Follows` (`POLICY_EXCLUDED_DOMAINS` / `USER_EXCLUDED_DOMAINS`) — даже если у пользователя включён DoH для остальных сайтов!

4. **Определение системного браузера по умолчанию и снятие жёсткого потолка `BrowserMaxShown = 5`:**
   - Читать `HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice\ProgId` → сопоставлять с `StartMenuInternet` / `Classes\<ProgId>\shell\open\command` → помечать `BrowserInfo.IsDefault = true` и ставить на первое место в списке.
   - Увеличить/сделать прокручиваемым список браузеров (уже есть `browserPanel.AutoScroll = true`!), подняв `BrowserMaxShown` с `5` до `12`.

---

### Этап 2. Движок управляемого Browser Inject (`src/app/BrowserPolicyInjector.cs` + `src/app/Engine.ps1`)

1. **Единый планировщик (`BrowserInjectPlan`):**
   - Для выбранного браузера (или опции «Все обнаруженные браузеры» — настраиваемо!) строит предпросмотр изменений до UAC:
     - список конкретных ключей реестра (`HKLM\SOFTWARE\Policies\...`) или путей (`policies.json`, `Local State`);
     - обнаруженные чужие политики (если есть → отказ/предупреждение без перезаписи);
     - требуется ли перезапуск браузера (`RequiresRestart`: `false` для Chrome/Edge/Brave/Yandex при базовом DoH-инжекте; `true` для Firefox/Gecko и для опции `QuicAllowed = 0`; `RequiresClose`: `true` для Opera).

2. **Исполнитель в `Engine.ps1` (под `operation.lock` и UAC):**
   - Новые действия (или флаги к `enable` / `restore`):
     - `-Action browser-inject -BrowserIds <ids> [-BrowserQuicCompat] [-FirefoxSplitMode]`
     - `-Action browser-rollback` (также вызывается автоматически внутри `Invoke-Restore` при полном отключении моста, если существует `browser-policy-backup.json`!)
   - **Chromium (Chrome, Edge, Brave, Yandex, Vivaldi, Chromium, Thorium):**
     - Создаёт/пишет только отсутствовавшие ключи: `DnsOverHttpsMode = "off"`, `BuiltInDnsClientEnabled = 0` (и при `-BrowserQuicCompat`: `EncryptedClientHelloEnabled = 0`, `QuicAllowed = 0`).
     - Сохраняет pre-image каждого значения и факт создания родительского ключа в `browser-policy-backup.json`.
   - **Firefox (Release / Dev / Nightly / ESR):**
     - При `-FirefoxSplitMode` (по умолчанию, если у пользователя уже настроен DoH): пишет `HKLM\SOFTWARE\Policies\Mozilla\Firefox\Preferences` → `network.trr.excluded-domains` (объединяя текущие исключения пользователя + домены из `profiles.json` без ведущей точки).
     - Иначе: пишет `HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS\Enabled = 0` (`DWORD`).
     - Для Gecko-форков (`waterfox`, `zen`, `librewolf`, `floorp`): merge-safe правка `<installDir>\distribution\policies.json` с SHA-256 бэкапом оригинала.
   - **Opera / Opera GX (неэлевированный пользовательский шаг, т.к. `%APPDATA%`):**
     - Проверка, что `opera.exe` не запущен из этой папки.
     - Атомарная правка `Local State` (`dns_over_https.mode = "off"`) с сохранением pre-image в `browser-user-backup.json` и симметричным откатом при отключении.

3. **Новые коды в `src/app/Messages.cs`, `src/app/Lang.cs` и `src/OWNERSHIP.md`:**
   - `BROWSER_INJECT_APPLIED` — настройки браузера применены (динамически)
   - `BROWSER_INJECT_RESTART_REQUIRED` — политика записана, требуется перезапуск браузера (Firefox / QUIC)
   - `BROWSER_INJECT_CLOSE_REQUIRED` — закройте Opera для применения настроек `Local State`
   - `BROWSER_INJECT_ROLLED_BACK` — политики браузера возвращены к исходным
   - `BROWSER_POLICY_FOREIGN_CONFLICT` — обнаружена чужая корпоративная политика браузера (не перезаписана)
   - `BROWSER_BUILTIN_VPN_ACTIVE` — активен встроенный VPN браузера (Edge Secure Network / Opera VPN / Brave VPN)

---

### Этап 3. Расширение каталога доменов (`src/app/profiles.json` + проверка `JC-1`)

1. Расширить `googleTargets` в `src/app/profiles.json` с 5 до 14 суффиксов (см. [GOOGLE_DOMAINS_CATALOG.md §3.1](GOOGLE_DOMAINS_CATALOG.md#31-профиль-браузер-googletargets-в-profilesjson)):
   ```json
   [".google.com", ".googleapis.com", ".gstatic.com", ".googleusercontent.com", ".google", ".goog", ".google.dev", ".withgoogle.com", ".deepmind.com", ".ai.studio", ".ai.dev", ".gvt1.com", ".ggpht.com", ".recaptcha.net"]
   ```
2. Расширить `targets` (Core) проверенными продакшн-хостами Antigravity (`cloudcode-pa.googleapis.com`, `antigravity-pa.googleapis.com`, `antigravity-unleash.goog`) **после** прогона `--network` по всем 7 основным профилям каталога (чтобы ни один Tier A профиль не потерял `TLS_OK`).
3. Обновить вспомогательный список корневых доменов для Firefox `network.trr.excluded-domains` (автогенерация из активных `targets` + `geminiTargets` + `googleTargets` со снятием ведущей точки и дедупликацией).
4. Проверить совместимость `Program.HasGoogle(...)` с существующими/старыми NRPT-наборами: если на машине стоят старые 5 правил от `1.2.2/1.2.3`, корректно распознавать их и предлагать обновление scope при переподключении.

---

### Этап 4. Интеграция в UI и `Doctor.cs` (в границах Visual Design Freeze)

1. **`MainForm.Browser.cs`:**
   - В существующей оверлей-панели выбора браузера (без добавления новых вкладок и без смены палитры/шрифта!) добавить кнопки **«Автонастройка»**, **«Все браузеры»** и **«Откатить политику»** рядом с «Открыть настройку браузера» и «Проверить снова».
   - Показывать понятный бейдж/подсказку:
     - Chrome/Edge/Brave/Yandex: *«Применится без перезапуска (временная политика AGDNS, снимется при отключении моста)»*;
     - Firefox/Gecko: *«Исключит только домены Google из DoH Firefox (потребуется перезапуск браузера)»*;
     - Opera/GX: *«Закройте Opera для автоматической настройки, либо отключите DoH в настройках»*.
   - При наличии запущенного браузера после применения показывать краткое напоминание обновить вкладку (`Ctrl+F5`) для сброса старых сокетов.
2. **`MainForm.Main.cs:452` (исправление статуса плитки «Браузер»):**
   - Заменить жёсткое `(i != 4 && BridgeVerified)` на честную проверку:
     - для `i == 4`: если `BridgeVerified && browserEvaluatedStatus == BypassStatus.Follows && !browserPendingRestart` → **`ServiceTileState.Verified`** (зелёная галочка `✓`!);
     - если `browserEvaluatedStatus == BypassStatus.Bypasses || browserPendingRestart` → **`ServiceTileState.Pending`** (янтарный индикатор внимания);
     - если браузер не выбран / `Other` / `Unknown` → **`ServiceTileState.Configured`** (синий индикатор).
3. **`Doctor.cs`:**
   - Добавить проверку статуса `BrowserInject` (`Applied` / `PendingRestart` / `ForeignConflict` / `BuiltInVpnActive`), а также проверять `ai.google.dev` и `antigravity-unleash.goog` в `SystemResolver` когда активен профиль «Браузер».

---

## 4. План верификации следующего таска

1. **Targeted & Offline тесты (`src/tools/test.ps1 -Mode FAST` и `-Mode STANDARD`):**
   - Юнит-тесты `Browsers.cs` (`MemoryBrowserEnv`):
     - `BuiltInDnsClientEnabled = 0` + `DnsOverHttpsMode = "secure"` → **ОБЯЗАН** вернуть `Bypasses` (регрессионный тест бага!);
     - `Opera` / `Opera GX` с `dns_over_https.opera.custom_servers` → `Bypasses`;
     - `Firefox` с 2 установками (Release + Developer Edition) → `MozillaInstallHash` выбирает правильный профиль;
     - `Firefox` с `network.trr.excluded-domains`, покрывающим Google-домены → `Follows` (`POLICY_EXCLUDED_DOMAINS`);
     - `Edge` с активным `secure_network` и `Opera` с `freedom.proxy_switcher.enabled = true` → `BuiltInVpnActive`;
     - `Yandex Browser` с `SOFTWARE\Policies\YandexBrowser\DnsOverHttpsMode = "off"` → `Follows` (`POLICY_OFF`).
   - Контрактные тесты `BrowserPolicyInjector`:
     - pre-image backup → inject → verify → rollback (0 остаточных ключей, пустые созданные ключи удалены);
     - чужая политика (`DnsOverHttpsMode = "secure"` уже была до AGDNS) → отказ `BROWSER_POLICY_FOREIGN_CONFLICT`, 0 мутаций;
     - ручной дрейф значения после inject → `restore` не трогает изменённый пользователем ключ;
     - Opera запущена → `BROWSER_INJECT_CLOSE_REQUIRED`, `Local State` не тронут;
     - `JC-1` (`Journal.Compat.Tests.ps1`) и `OWNERSHIP_DOC` — 100% PASS;
     - `UI_SCALE` 96–192 DPI (RU/EN) и `UI_SMOKE_STATES` (включая состояния плитки `Браузер`: `Verified`, `Pending`, `Configured`) — 100% PASS.
2. **Живая проверка на стенде Windows 11 (`tools/Test-Stand.ps1`) и реальных браузерах:**
   - Chrome, Edge, Firefox (с включённым DoH Cloudflare → проверка, что `gemini.google.com`, `aistudio.google.com`, `ai.google.dev`, `antigravity.google`, `antigravity-unleash.goog`, `stitch.withgoogle.com`, `deepmind.com` идут через SNI-прокси, а посторонний сайт остаётся вне моста!).
   - Проверка полного отката: после `--restore` в `chrome://policy`, `edge://policy`, `about:policies` нет записей AGDNS, баннер «Управляется организацией» исчез, `verify-host` показывает `NoSystemDrift = true`.
