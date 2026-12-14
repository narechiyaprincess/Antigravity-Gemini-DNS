# Исследование механизмов DNS, DoH и Browser Inject для AGDNS 1.2.4

Дата исследования: **14 декабря 2026 года**  
Окружение живой верификации: Windows 11 Pro `10.0.28000` (x64), AGDNS `1.2.4` (`free.pereval.top` / `dns.bezmezhau.com` / `dns.malw.link`), Chrome, Microsoft Edge, Mozilla Firefox, Firefox Developer Edition, Zen Browser, Thorium, Playwright Firefox.

---

## 1. Диагностика текущего состояния AGDNS 1.2.4: почему «Браузер» работает нестабильно

Аудит `src/app/Browsers.cs`, `src/app/MainForm.Browser.cs`, `src/app/MainForm.Main.cs`, `src/app/Engine.ps1`, `src/app/profiles.json` и живые тесты выявили **7 конкретных технических причин**, почему у пользователей DNS-свитчер либо плохо распознаёт браузер, либо не маршрутизирует Google-домены в браузере:

### Причина 1. Плитка «Браузер» программно лишена статуса `Verified`
В `src/app/MainForm.Main.cs:452`:
```csharp
else states[i] = !inst
    ? ServiceTileState.Unavailable
    : (i != 4 && BridgeVerified)
        ? ServiceTileState.Verified
        : ServiceTileState.Configured;
```
Даже когда мост активен, NRPT-правила применены и браузер реально следует системному DNS, индекс `4` («Браузер») жёстко переводится в `ServiceTileState.Configured` (синяя мишень `◎` вместо зелёной галочки `✓`), что вводит пользователя в заблуждение, будто браузер не подключён.

### Причина 2. Ложноположительный вердикт `Follows` при `BuiltInDnsClientEnabled == 0`
В `src/app/Browsers.cs:158` и `Browsers.cs:179`:
```csharp
if (builtInPolicy == 0) return V(BypassStatus.Follows, "POLICY_BUILTIN_DNS_OFF", true, false);
```
По официальной документации **Microsoft Edge** и **Chromium Enterprise**, политика `BuiltInDnsClientEnabled = 0` отключает встроенный асинхронный DNS-клиент **только для незашифрованных запросов** — для DNS-over-HTTPS Chromium **всегда** использует встроенный DNS-клиент независимо от `BuiltInDnsClientEnabled`:
> *"This does not dictate whether DoH is active, as Edge/Chrome always handles DoH via its built-in resolver."*

Следовательно, если у пользователя задан `BuiltInDnsClientEnabled = 0`, но включён `DnsOverHttpsMode = "secure"` (политикой или в `Local State`), браузер **обходит Windows NRPT и `hosts`**, а AGDNS ошибочно сообщает: *«Google в браузере пойдёт через мост»*.

### Причина 3. Отсутствие активной настройки (Browser Inject)
Сейчас `Browsers.cs` — строго read-only наблюдатель. Если у пользователя в браузере включён «Безопасный DNS» (Cloudflare, Google, Quad9, AdGuard, NextDNS, Яндекс Protect/DoH или региональный rollout Firefox), AGDNS лишь показывает предупреждение и копирует `chrome://settings/security` в буфер обмена. У большинства пользователей это приводит к одному из трёх срывов:
- пользователь нажимает «Продолжить» без отключения DoH → браузер продолжает обходить мост;
- в Edge/Opera/Yandex внутренний URL настроек не открывается из командной строки (или поменял путь, как `edge://settings/privacy/security`);
- в Opera/Yandex/Vivaldi/Waterfox/Zen `Browsers.cs` возвращает `NOT_VERIFIED` / `OTHER` и даже не показывает кнопку открытия настроек.

### Причина 4. Ошибки детекции конкретных браузеров в `Browsers.cs`
- **Opera / Opera GX:** `Browsers.cs` читает только `dns_over_https.templates`, тогда как Opera хранит пользовательский DoH в `dns_over_https.opera.custom_servers` (в `%APPDATA%\Opera Software\Opera Stable\Local State` и `Opera GX Stable\Local State`). Кроме того, `Browsers.cs` объединяет Opera и Opera GX в один `Id = "opera"` и не проверяет встроенный Opera VPN (`Preferences -> freedom.proxy_switcher.enabled`).
- **Yandex Browser:** помечен `Full = false`, поэтому всегда отдаёт `NOT_VERIFIED`, если не найден явный обход; не указан `SettingsUrl = "browser://settings/security"`.
- **Firefox и Gecko-форки:**
  - `if (found.Any(b => b.Id == k.Id)) return;` отбрасывает вторую установку Firefox (на тестовом ПК одновременно установлены `Firefox Developer Edition` в `Program Files` и `Mozilla Firefox` в `%LOCALAPPDATA%`).
  - `FirefoxProfileDir` берёт **первую** секцию `[Install...]` из `profiles.ini`, не вычисляя хэш конкретной папки установки (**CityHash64 от UTF-16-LE пути установки** в верхнем регистре hex). В результате проверяется чужой профиль!
  - Не проверяются `doh-rollout.mode`, `doh-rollout.home-region`, `doh-rollout.disable-heuristics` и `network.trr.excluded-domains`. На тестовом ПК в `prefs.js` Firefox Developer Edition и Zen присутствуют `doh-rollout.doneFirstRun = true` и `doh-rollout.home-region = "SE"` / `"NL"` при отсутствии `network.trr.mode`.
- **Microsoft Edge:** не проверяется встроенный Cloudflare-VPN (`Microsoft Edge Secure Network`, ключи `edge_vpn` / `secure_network` в `Default\Preferences`).
- **Лимит `BrowserMaxShown = 5`** и отсутствие в каталоге популярных браузеров: Opera GX (отдельно), Zen Browser, LibreWolf, Floorp, Thorium, Arc, Chromium.
- **Игнорирование системного браузера по умолчанию:** не читается `HKCU\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice\ProgId`, чтобы подсветить/предвыбрать реальный основной браузер пользователя.

### Причина 5. Неполный список доменов Google / AI в `profiles.json`
Живое тестирование в Playwright Firefox (при активном мосте `free.pereval.top`) доказало:
- `https://aistudio.google.com` → `200 OK` через SNI-прокси `144.31.159.214`;
- `https://antigravity.google` → `200 OK` через SNI-прокси `144.31.159.214`;
- `https://ai.google.dev` → **проскочил мимо NRPT напрямую на `64.233.163.141`**, потому что `.google.dev` отсутствует в `googleTargets`!
- Отсутствуют `.goog` (`antigravity-unleash.goog`, `scf.usercontent.goog`, `safecontentframe.static.usercontent.goog`, `signaler-pa.apis-tpczero.goog`, `o.pki.goog`), `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net`. Полная карта — в [GOOGLE_DOMAINS_CATALOG.md](GOOGLE_DOMAINS_CATALOG.md).

### Причина 6. Конфликт QUIC / HTTP/3 (`Alt-Svc`) и ECH со SNI-прокси
SNI-прокси (`free.pereval.top`, `dns.bezmezhau.com`, `dns.malw.link`) маршрутизируют трафик по открытому полю **SNI** в TLS ClientHello поверх **TCP/443**.
Живая проверка на этой машине показала:

| Провайдер | SNI-прокси IP | TCP/443 (TLS + h2) | UDP/443 (QUIC Initial) | Заголовок `Alt-Svc` от Google |
| --- | --- | --- | --- | --- |
| `free.pereval.top` | `144.31.159.214` | **OK (`h2`, 158 мс)** | **TIMEOUT (дропается)** | `h3=":443"; ma=2592000, h3-29=":443"; ma=2592000` |
| `dns.bezmezhau.com` | `143.20.64.55` | **OK (`h2`, 316 мс)** | **TIMEOUT (дропается)** | *(без `Alt-Svc` на `HEAD /`)* |

Последствия для браузеров:
1. Получив `Alt-Svc: h3=":443"; ma=2592000`, браузер кеширует использование HTTP/3 на **30 суток** и на последующих переходах шлёт UDP/443 в SNI-прокси, вызывая задержки fallback или подвисания.
2. Если браузер уже держал открытый QUIC/HTTP2 сокет к прямому IP Google до включения моста, `Clear-DnsClientCache` в Windows **не сбрасывает** внутренний DNS-кеш и пул сокетов уже запущенного браузера — вкладка продолжает ходить мимо моста до закрытия сокета или перезапуска/сброса.
3. Если провайдер вернёт `HTTPS` (Type 65) запись с ключом **ECH (Encrypted Client Hello)**, браузер зашифрует внутренний SNI (`gemini.google.com`), подставив внешний `public_name`, и SNI-прокси физически не сможет направить соединение. (Проверенные `pereval` и `bezmezhau` вырезают `AAAA` и `HTTPS` записи на проксируемых AI-доменах, но сторонние/кастомные DoH-профили могут их пропускать.)

### Причина 7. Особенности Windows 10 и `hosts`-фолбэка
На Windows 10 (где нет встроенного Win11 `Add-DnsClientDohServerAddress`) AGDNS использует совместимый режим NRPT или запасной режим `ALT_HOSTS` (`C:\Windows\System32\drivers\etc\hosts`).
По подтверждённому поведению Chromium и Firefox:
- при `DnsOverHttpsMode = "secure"` (или `network.trr.mode = 3`) браузер **игнорирует системный файл `hosts`**, отправляя запрос напрямую на внешний DoH-сервер;
- следовательно, без отключения/исключения браузерного DoH на Windows 10 не сработает ни NRPT, ни `ALT_HOSTS`.

---

## 2. Как работают DNS и политики в каждом браузере (подтверждено документацией)

### 2.1. Как движки браузеров взаимодействуют с Windows NRPT

#### Chromium (`Chrome`, `Edge`, `Brave`, `Yandex`, `Vivaldi`, `Opera`, `Thorium`, `Arc`)
Источник: `net/dns/dns_config_service_win.cc`, `net/dns/host_resolver_manager.cc`, Chrome Enterprise & Microsoft Edge Policy Reference.

1. При чтении конфигурации Windows (`DnsConfigServiceWin`), Chromium проверяет наличие правил Windows NRPT (`settings.have_name_resolution_policy` — ключи реестра `DnsPolicyConfig`).
2. При обнаружении NRPT Chromium выставляет `dns_config.unhandled_options = true`, что заставляет движок **отключить встроенный асинхронный DNS-клиент и автоматический апгрейд DoH**, передавая разрешение имён системному резолверу Windows (Winsock / `DnsQuery`).
3. **Критическое исключение:** если включён явный DoH — `DnsOverHttpsMode = "secure"` **или** `DnsOverHttpsMode = "automatic"` **с явно заданным `DnsOverHttpsTemplates`** (либо пользователь выбрал сторонний DoH-провайдер в настройках) — Chromium **обходит `unhandled_options`, обходит `BuiltInDnsClientEnabled = 0`, обходит Windows NRPT и обходит `hosts`**.
4. **Динамическое обновление политик (без перезапуска!):**
   - В `policy_loader_win.cc` Chromium использует Win32 `RegNotifyChangeKeyValue` для отслеживания изменений в `HKLM\SOFTWARE\Policies\...` и `HKCU\SOFTWARE\Policies\...`.
   - Согласно официальным таблицам Chrome Enterprise и Microsoft Edge:
     - `DnsOverHttpsMode`: **Dynamic Refresh = Yes** (применяется на лету!).
     - `BuiltInDnsClientEnabled`: **Dynamic Refresh = Yes** (применяется на лету!).
     - `EncryptedClientHelloEnabled`: **Dynamic Refresh = Yes** (применяется на лету!).
     - `QuicAllowed`: **Dynamic Refresh = No** (требует перезапуска браузера).
   - Ручное принудительное обновление без рестарта: `chrome://policy` / `edge://policy` / `brave://policy` / `browser://policy` → *Reload policies*.
   - **Побочный эффект реестровых политик:** пока в `HKLM\SOFTWARE\Policies\...` присутствует хотя бы один ключ, Chromium показывает в меню/настройках надпись *«Браузером управляет организация»* («Managed by your organization»). Как только AGDNS удаляет свои ключи при отключении моста (если других чужих политик нет), надпись **полностью исчезает**.

#### Gecko (`Firefox`, `Firefox Developer Edition`, `Nightly`, `ESR`, `Waterfox`, `Zen`, `LibreWolf`, `Floorp`)
Источник: Mozilla Policy Templates (`mozilla.github.io/policy-templates`), `DoHHeuristics.sys.mjs`, `network.trr.*`.

1. **Эвристики DoH (`DoHHeuristics.sys.mjs`):** при региональном авто-включении DoH (`doh-rollout.mode`) Firefox проверяет платформенный флаг `platformChecks.nrpt` (реестр `DnsPolicyConfig`). Если NRPT обнаружен, автоматический rollout должен отключиться. **Однако**, если пользователь сам включил DoH в настройках (`network.trr.mode = 2` «Усиленная защита» или `3` «Максимальная защита»), эвристики **не отключают** DoH — браузер обходит Windows NRPT!
2. **Уникальное преимущество Firefox — доменные исключения (`ExcludedDomains` / `network.trr.excluded-domains`):**
   - В политике `DNSOverHTTPS` (через реестр `HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS` или `<installDir>\distribution\policies.json`) поддерживаются:
     - `Enabled` (`DWORD`: `0` → `network.trr.mode = 5`, `1` → `mode = 2` или `3`);
     - `Fallback` (`DWORD`: `1` → `mode = 2`, `0` → `mode = 3`);
     - `Locked` (`DWORD`: `1` блокирует UI);
     - `ProviderURL` (`REG_SZ`);
     - `ExcludedDomains` (подключ `ExcludedDomains` со строками `1`, `2`, `3`… или JSON-массив).
   - **Важный нюанс:** в политике `DNSOverHTTPS` указание `ExcludedDomains` без `Enabled` может игнорироваться движком политик Firefox. Чтобы **не трогать** пользовательский DoH (Cloudflare/NextDNS и т.п.) и вырезать из DoH **только домены Google/AI**, используется политика `Preferences`:
     ```json
     {
       "policies": {
         "Preferences": {
           "network.trr.excluded-domains": {
             "Value": "google.com,googleapis.com,gstatic.com,googleusercontent.com,google,goog,google.dev,withgoogle.com,deepmind.com,ai.studio,ai.dev,gvt1.com,ggpht.com,recaptcha.net",
             "Status": "default"
           }
         }
       }
     }
     ```
     *(Либо `Status: "locked"` при активном мосте, с сохранением существующих пользовательских исключений и полным откатом при отключении.)*
   - Для полного отключения DoH на время работы моста: `DNSOverHTTPS -> Enabled = 0` (`network.trr.mode = 5`).
   - Для QUIC/ECH: `DisableEncryptedClientHello = true` (в `policies.json` / реестре), `network.http.http3.enable = false` (при необходимости через `Preferences`).
3. **Ограничение перезапуска:** Firefox читает `HKLM\SOFTWARE\Policies\Mozilla\Firefox` и `distribution\policies.json` **только при старте процесса** (dynamic refresh отсутствует). После применения политики Firefox нужно перезапустить (`about:restartrequired` или закрыть/открыть).
4. **Точное сопоставление профиля для нескольких установок (`profiles.ini` / `installs.ini`):**
   - Начиная с Firefox 67, каждой папке установки соответствует хэш **CityHash64 v1.0.0** от абсолютного пути к папке установки (без имени `firefox.exe`), закодированного в **UTF-16-LE**, в виде шестнадцатеричной строки в верхнем регистре без ведущих нулей (например, `C:\Program Files\Firefox Developer Edition` → `CA9422711AE1A81C`).
   - Именно этот ключ используется в `[Install<HASH>]` в `profiles.ini` и `[<HASH>]` в `installs.ini`.

---

### 2.2. Сводная матрица 6 основных браузеров + 8 дополнительных

| # | Браузер | Исполняемый файл / каналы | Registry Policy (HKLM/HKCU) | Файл конфига / профиля | URL настроек DNS | Реакция на Registry Policy | Динамический refresh | Встроенные обходы (VPN / DNSCrypt / DoH) | Рекомендуемый метод AGDNS Inject |
|---|---|---|---|---|---|---|---|---|---|
| 1 | **Google Chrome** | `chrome.exe` (`Chrome`, `Chrome Beta`, `Chrome Dev`, `Chrome SxS`) | `SOFTWARE\Policies\Google\Chrome` | `%LOCALAPPDATA%\Google\Chrome\User Data\Local State` (`dns_over_https.mode`, `.templates`) | `chrome://settings/security` | Полная (официальная) | **Да** (`DnsOverHttpsMode`, `BuiltInDnsClientEnabled`, `EncryptedClientHelloEnabled`); `QuicAllowed` — рестарт | Secure DNS (`Local State`) | **Registry Policy** (`DnsOverHttpsMode="off"`, `BuiltInDnsClientEnabled=0`) + откат |
| 2 | **Microsoft Edge** | `msedge.exe` (`Edge`, `Beta`, `Dev`, `Canary`) | `SOFTWARE\Policies\Microsoft\Edge` | `%LOCALAPPDATA%\Microsoft\Edge\User Data\Local State` + `Default\Preferences` | `edge://settings/privacy/security` (fallback `edge://settings/privacy`) | Полная (официальная) | **Да** (`DnsOverHttpsMode`, `BuiltInDnsClientEnabled`, `EncryptedClientHelloEnabled`); `QuicAllowed` — рестарт | Secure DNS + **Edge Secure Network** (`Default\Preferences` → `edge_vpn` / `secure_network`) | **Registry Policy** (`DnsOverHttpsMode="off"`, `BuiltInDnsClientEnabled=0`) + детекция Edge Secure Network |
| 3 | **Mozilla Firefox** | `firefox.exe` (Release, Developer Edition, Nightly, ESR) | `SOFTWARE\Policies\Mozilla\Firefox` (`\DNSOverHTTPS`, `\Preferences`) | `<installDir>\distribution\policies.json` + `%APPDATA%\Mozilla\Firefox\profiles.ini` (CityHash64) + `prefs.js` / `user.js` | `about:preferences#privacy` | Полная (единый ключ `Mozilla\Firefox` для всех каналов Mozilla) | **Нет** (нужен перезапуск Firefox) | TRR (`network.trr.mode` 2/3) + региональный `doh-rollout` | **Registry Policy** (`Preferences` → `network.trr.excluded-domains` для split-DoH **или** `DNSOverHTTPS\Enabled=0`) + запрос перезапуска |
| 4 | **Opera / Opera GX / Opera Air** | `opera.exe` (различать по пути `\Opera\`, `\Opera GX\`, `\Opera Air\`) | **Не поддерживается** (Opera игнорирует стандартные Chromium GPO в реестре!) | `%APPDATA%\Opera Software\Opera Stable\Local State`, `Opera GX Stable\Local State`, `Opera Air Stable\Local State` (`dns_over_https.mode`, `.templates`, `.opera.custom_servers`) + `Preferences` | `opera://settings/?search=dns` (fallback `opera://settings/security`) | **Игнорирует** | **Нет** (чтение `Local State` при старте) | Secure DNS (`opera.custom_servers`) + **Opera Built-in VPN** (`Preferences` → `freedom.proxy_switcher.enabled`) | **Атомарный патчер `Local State`** (строго при закрытой Opera, с SHA-256 бэкапом и откатом) + детекция Opera VPN + fallback-гайд если запущена |
| 5 | **Brave** | `brave.exe` (`Brave-Browser`, `Beta`, `Nightly`) | `SOFTWARE\Policies\BraveSoftware\Brave` | `%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data\Local State` | `brave://settings/security` | Полная (официальная) | **Да** (`DnsOverHttpsMode`, `BuiltInDnsClientEnabled`) | Secure DNS + **Brave Firewall + VPN** (`BraveVPNDisabled`) | **Registry Policy** (`DnsOverHttpsMode="off"`, `BuiltInDnsClientEnabled=0`) + детекция Brave VPN |
| 6 | **Yandex Browser** | `browser.exe` (путь содержит `\Yandex\`) | `SOFTWARE\Policies\YandexBrowser` (официальный ADMX «Яндекс Браузер для организаций») | `%LOCALAPPDATA%\Yandex\YandexBrowser\User Data\Local State` + `Default\Preferences` | `browser://settings/security` | Полная (официальная) | **Да** (`DnsOverHttpsMode`, `BuiltInDnsClientEnabled`) | Secure DNS (DoH) + **Yandex Protect / DNSCrypt** | **Registry Policy** (`HKLM\SOFTWARE\Policies\YandexBrowser`: `DnsOverHttpsMode="off"`, `BuiltInDnsClientEnabled=0`) + проверка `Local State`/`Preferences` |
| 7 | **Vivaldi** | `vivaldi.exe` | `SOFTWARE\Policies\Vivaldi` (также может читать `Google\Chrome` в зависимости от сборки) | `%LOCALAPPDATA%\Vivaldi\User Data\Local State` | `vivaldi://settings/privacy/` | Частичная (зависит от версии Chromium) | Частично / рестарт | Secure DNS | **Registry Policy** (`Policies\Vivaldi`) + fallback-проверка `Local State` |
| 8 | **Waterfox** | `waterfox.exe` | Нестабильный вендор-ключ; надёжен `policies.json` | `<installDir>\distribution\policies.json` + `%APPDATA%\Waterfox\profiles.ini` | `about:preferences#privacy` | Через `distribution\policies.json` | **Нет** (рестарт) | TRR (`network.trr.mode`) | **`distribution\policies.json`** (merge-safe JSON с бэкапом) |
| 9 | **Zen Browser** | `zen.exe` | Надёжен `distribution\policies.json` | `<installDir>\distribution\policies.json` + `%APPDATA%\zen\profiles.ini` | `about:preferences#privacy` | Через `distribution\policies.json` | **Нет** (рестарт) | TRR + `doh-rollout` (на тестовом ПК: `home-region="NL"`) | **`distribution\policies.json`** (merge-safe JSON с бэкапом) |
| 10 | **LibreWolf** | `librewolf.exe` | Надёжен `distribution\policies.json` (учитывать `librewolf.cfg`) | `<installDir>\distribution\policies.json` + `%APPDATA%\librewolf\profiles.ini` | `about:preferences#privacy` | Через `distribution\policies.json` | **Нет** (рестарт) | Hardened prefs / TRR | **`distribution\policies.json`** + предупреждение о `librewolf.cfg` |
| 11 | **Floorp** | `floorp.exe` | `SOFTWARE\Policies\Mozilla\Floorp` + `policies.json` | `<installDir>\distribution\policies.json` + `%APPDATA%\Floorp\profiles.ini` | `about:preferences#privacy` | Поддерживает оба пути | **Нет** (рестарт) | TRR | **`distribution\policies.json`** / Registry |
| 12 | **Thorium** | `thorium.exe` | `SOFTWARE\Policies\Google\Chrome` / `Chromium` | `%LOCALAPPDATA%\Thorium\User Data\Local State` | `chrome://settings/security` | Читает Chromium/Chrome политики | **Да** | Secure DNS | **Registry Policy** (`Policies\Chromium` / `Local State`) |
| 13 | **Chromium / Ungoogled** | `chrome.exe` (`\Chromium\`) | `SOFTWARE\Policies\Chromium` | `%LOCALAPPDATA%\Chromium\User Data\Local State` | `chrome://settings/security` | Полная | **Да** | Secure DNS | **Registry Policy** (`Policies\Chromium`) |
| 14 | **Arc (Windows)** | `Arc.exe` (MSIX / WindowsApps) | Ограниченная поддержка реестра из-за MSIX-песочницы | `%LOCALAPPDATA%\Packages\TheBrowserCompany.Arc_*\LocalCache\Local\Arc\User Data\Local State` | `arc://settings/security` | Ограниченная | — | Secure DNS | Read-only детекция `Local State` + инструкция UI |

---

## 3. Сравнение всех возможных архитектур «Browser Inject»

Ниже разобраны все 5 технически существующих на Windows подходов с честной оценкой безопасности, приватности, совместимости и влияния на антивирусы/античиты:

| Подход | Как работает | Работает на всех 6 браузерах? | Селективность (только Google?) | Приватность / Безопасность | Недостатки и ограничения | Вердикт для AGDNS |
|---|---|---|---|---|---|---|
| **A. Windows NRPT + Обратимый Browser Policy Inject** *(+ `Local State` адаптер для Opera)* | Windows NRPT маршрутизирует только домены Google/AI в DoH-провайдер. AGDNS временно ставит браузеру политику следования системному DNS (или `excluded-domains` в Firefox), а при отключении моста чисто откатывает её. | **Да (6/6 + форки)** | **Да (100% селективно)** | **Максимальная:** нет MITM, нет Root CA, нет фонового перехвата чужого трафика; сторонний Smart DNS видит только Google-домены. | В Chromium-браузерах видна надпись *«Управляется организацией»* пока включён мост (исчезает при отключении). Firefox и Opera требуют перезапуска. На Win10 без системного DoH нужен fallback (подход B). | **ОСНОВНОЙ РЕКОМЕНДУЕМЫЙ ДЛЯ 1.2.4** |
| **B. Локальный Loopback Split-DNS Forwarder (`127.0.0.53:53`) + NRPT + Подход A** | Локальный мини-форвардер принимает DNS только на loopback, проксирует по HTTP/2 DoH только целевые домены и на лету вырезает `AAAA` и `HTTPS` (Type 65) записи. | **Да (Win10 + Win11)** | **Да (100% селективно)** | Высокая (локальный loopback, без MITM/Root CA). | Требует фонового процесса/службы, свободного порта 53 на выделенном loopback-адресе, аккуратного жизненного цикла при сбое. Всё равно требует Подхода A, если у пользователя принудительно включён DoH в браузере. | **РЕКОМЕНДОВАНО ДЛЯ 1.3.0 (Beta X01)** — особенно для Win10 и вырезания `HTTPS`/`AAAA` |
| **C. Прямой DoH Inject в браузер** (`DnsOverHttpsMode="secure"`, `DnsOverHttpsTemplates="https://free.pereval.top/dns-query"`) | Прописывает адрес Smart DNS провайдера напрямую в политику DoH каждого браузера. | Да (5/6 через GPO, Opera через `Local State`) | **НЕТ — 100% ВСЕХ сайтов!** | **НЕПРИЕМЛЕМО как дефолт:** банки, Госуслуги, почта, корпоративная сеть и вся история DNS уходят стороннему community-провайдеру; ломает LAN/intranet. | Нарушает базовый инвариант приватности и scope AGDNS. При падении провайдера ломает весь интернет в браузере. | **ОТКЛОНЕНО** (допустимо только как осознанное ручное действие пользователя вне AGDNS) |
| **D. Локальный DoH-сервер с собственным Root CA** | Локальный HTTPS-сервер `https://127.0.0.1/dns-query` + установка самоподписанного корневого сертификата в Windows Trust Store. | Да | Да | **КРИТИЧЕСКИЙ РИСК БЕЗОПАСНОСТИ:** установка локального Root CA — поверхность атаки уровня MITM, вызывает алерты AV/EDR и противоречит модели доверия AGDNS. | Недопустимо для публичной утилиты с открытым кодом и репутацией безопасности. | **СТРОГО ОТКЛОНЕНО** |
| **E. WinDivert / WFP перехват пакетов (блок UDP/443 QUIC и DoH IP) или системный PAC/Proxy** | Драйвер ядра перехватывает DNS/QUIC/TLS-пакеты любых процессов или переводит браузер на локальный HTTP/SOCKS-прокси. | Да | Зависит от реализации | Низкая совместимость: драйверы WinDivert/WFP конфликтуют с античитами (Vanguard, EAC, BattlEye), VPN-клиентами, EDR и требуют подписи EV/WHQL. | Тяжёлая инфраструктура, противоречит концепции лёгкого portable EXE без драйверов. | **ОТКЛОНЕНО** (PAC/Proxy отложен в `docs/v1.3.0/CONNECTION_AND_LOCAL_MODE.md`) |

---

## 4. Ключевые технические детали безопасного Browser Inject (для реализации)

### 4.1. Принцип минимального вмешательства («Не ломать чужие политики»)
AGDNS **никогда** не имеет права затирать корпоративные GPO или сторонние политики:
1. Перед записью любого ключа в `HKLM\SOFTWARE\Policies\...` (или `policies.json` / `Local State`) фиксируется **pre-image** в `browser-policy-backup.json` (в `%ProgramData%\AntigravityDnsUnlocker\`, под тем же `operation.lock` и ACL, что и `conflict-backup.json`).
2. Если целевое значение (`DnsOverHttpsMode`, `DNSOverHTTPS\Enabled` и т.д.) **уже задано чужой политикой** (GPO/MDM/антивирусом) и конфликтует с мостом — AGDNS **отказывается перезаписывать его скрытно** (`BROWSER_POLICY_FOREIGN_CONFLICT`) и честно показывает, какой ключ реестра мешает.
3. Если ключ отсутствовал — AGDNS записывает его вместе с собственным маркером владения в журнале бэкапа (`ExistedBefore = false`, `AppliedValue`, `AppliedUtc`).
4. При отключении моста (`restore` / снятии флага «Браузер») AGDNS сверяет текущее значение с `AppliedValue`:
   - если значение совпадает — удаляет только свои значения (и пустой созданный собой подключ), полностью убирая баннер *«Управляется организацией»*;
   - если пользователь/администратор изменил ключ вручную — оставляет его нетронутым (аналогично `Assert-OwnedRule` для NRPT).

### 4.2. Что именно записывать в каждый движок

#### Chromium (Chrome, Edge, Brave, Yandex, Vivaldi, Chromium)
Базовый безопасный набор (применяется на лету, без перезапуска!):
- `DnsOverHttpsMode` (`REG_SZ`) = `"off"`
- `BuiltInDnsClientEnabled` (`REG_DWORD`) = `0`

Расширенный опциональный набор «Совместимость со SNI-прокси» (включается опцией/флагом, т.к. `QuicAllowed` требует перезапуска, а отключение QUIC влияет на все сайты в браузере):
- `EncryptedClientHelloEnabled` (`REG_DWORD`) = `0` *(Dynamic Refresh = Yes; защищает от поломки SNI-прокси на кастомных провайдерах, если те отдают ECH)*
- `QuicAllowed` (`REG_DWORD`) = `0` *(требует перезапуска браузера; устраняет 30-дневный кеш `Alt-Svc: h3` на SNI-прокси без UDP/443)*

> [!TIP]
> **Рекомендация по QUIC:** по умолчанию включать только `DnsOverHttpsMode = "off"` + `BuiltInDnsClientEnabled = 0` (мгновенно работает без перезапуска и не замедляет остальные сайты!). Переключатель `QuicAllowed = 0` + `EncryptedClientHelloEnabled = 0` вынести как явную опцию «Ускорить совместимость со SNI-прокси (отключить QUIC/ECH)» на случай зависаний `gemini.google.com` из-за `Alt-Svc: h3`.

#### Firefox и Gecko-форки
Два режима на выбор (по умолчанию **Smart Split**, если у пользователя уже включён DoH; иначе **Direct Follow**):
1. **Smart Split Mode (сохраняет пользовательский DoH для всех сайтов, кроме Google/AI):**
   - Реестр `HKLM\SOFTWARE\Policies\Mozilla\Firefox\Preferences` (или `<installDir>\distribution\policies.json` для Waterfox / Zen / LibreWolf / Floorp):
     - Ключ `network.trr.excluded-domains`: объединяет существующие исключения пользователя + канонический список корневых доменов Google/AI из `profiles.json`.
   - Примечание: в Firefox `network.trr.excluded-domains` принимает домены **без ведущей точки** (например `google.com,googleapis.com,gstatic.com,googleusercontent.com,google,goog,google.dev,withgoogle.com,deepmind.com,ai.studio,ai.dev,gvt1.com,ggpht.com,recaptcha.net`), и Firefox автоматически исключает и сам домен, и все его поддомены.
2. **Direct Follow Mode (полное следование системному DNS на время работы моста):**
   - `HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`: `Enabled` (`REG_DWORD`) = `0`, `Locked` (`REG_DWORD`) = `0`.
3. **Запрос перезапуска:** проверять `Process.GetProcessesByName("firefox")` (и `zen`/`waterfox`/`librewolf`/`floorp`) — если браузер запущен на момент записи политики, показать чёткий статус `PendingRestart` («Перезапустите Firefox, чтобы настройки DNS вступили в силу»).

#### Opera / Opera GX / Opera Air
1. Проверка, запущен ли процесс `opera.exe` по пути выбранной установки.
2. Если **Opera закрыта**:
   - Проверить reparse point и размер `Local State` (`<= 16 MiB`).
   - Сохранить SHA-256 и резервную копию исходного блока `dns_over_https` в user-backup (`%LOCALAPPDATA%\AntigravityDnsUnlocker\browser-user-backup.json`).
   - Атомарно обновить `dns_over_https.mode = "off"` (через temp-файл + `Flush(true)` + `File.Replace`).
   - При отключении моста — атомарно вернуть исходный `dns_over_https.mode` (если Opera закрыта и хеш/состояние не разошлись).
3. Если **Opera запущена**:
   - Не редактировать `Local State` «на живую» (Opera перезапишет файл при закрытии!).
   - Предложить пользователю: *«Закройте Opera и нажмите «Применить», либо отключите «DNS через HTTPS» в `opera://settings/?search=dns`»*.
4. Отдельно проверять `Preferences -> freedom.proxy_switcher.enabled == true` (встроенный Opera VPN) и предупреждать, что VPN Opera полностью обходит DNS-мост.

### 4.3. Уведомление об очистке сокетов запущенного браузера
Даже после успешного dynamic refresh политик в Chrome/Edge/Brave/Yandex уже открытая вкладка `gemini.google.com` может ещё 1–3 минуты переиспользовать старый пул HTTP/2/QUIC-сокетов.
Решение в UI:
- после успешного Browser Inject при уже запущенном браузере показать краткую подсказку: *«Если вкладка Gemini уже была открыта, обновите её через Ctrl+F5 или перезапустите браузер (сброс сокетов: `chrome://net-internals/#sockets`)»*.

---

## 5. Источники и ссылки верификации

- **Chromium Networking / Policy Source:** `net/dns/dns_config_service_win.cc` (`have_name_resolution_policy`, `unhandled_options`), `components/policy/core/common/policy_loader_win.cc` (`RegNotifyChangeKeyValue`), Chrome Enterprise Policy List (`DnsOverHttpsMode`, `DnsOverHttpsTemplates`, `BuiltInDnsClientEnabled`, `EncryptedClientHelloEnabled`, `QuicAllowed`).
- **Microsoft Learn:** Microsoft Edge Browser Policy Documentation (`DnsOverHttpsMode`, `BuiltInDnsClientEnabled`, `QuicAllowed`), Windows PowerShell `Add-DnsClientNrptRule` и спецификация NRPT Suffix vs FQDN (leading period).
- **Mozilla:** Mozilla Policy Templates (`DNSOverHTTPS`, `ExcludedDomains`, `Preferences`, `DisableEncryptedClientHello`), `DoHHeuristics.sys.mjs` (`platformChecks.nrpt`), алгоритм install hash `CityHash64` (UTF-16-LE) для `profiles.ini` / `installs.ini`.
- **Yandex Browser for Organizations:** `yandex.ru/support/browser-corporate` (`SOFTWARE\Policies\YandexBrowser`, `DnsOverHttpsMode`, `DnsOverHttpsTemplates`).
- **Brave:** Brave Group Policy Documentation (`SOFTWARE\Policies\BraveSoftware\Brave`, `DnsOverHttpsMode`, `BuiltInDnsClientEnabled`).
- **Opera:** Opera `Local State` JSON (`dns_over_https.mode`, `dns_over_https.opera.custom_servers`) и отсутствие поддержки стандартных Chromium Registry GPO.
- **Живые локальные проверки (14.12.2026):** `Resolve-DnsName`, `Get-DnsClientNrptPolicy -Effective`, RFC 8484 DoH (`A`/`AAAA`/`HTTPS` Type 65), TCP/443 vs UDP/443 QUIC probe, `HEAD /` `Alt-Svc` header inspection, Playwright Firefox live navigation (`serverAddr()`).
