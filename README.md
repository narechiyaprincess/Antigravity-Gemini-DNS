<p align="center">
  <img src="assets/brand/readme-hero-1.2.4-ru.png" alt="AGDNS 1.2.4 — выборочный DNS/DoH-мост, обратимый Browser Inject и встроенный патчер для Windows 10/11 x64" width="100%">
</p>

<p align="center">
  <a href="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.2"><img src="https://img.shields.io/badge/release-v1.2.4.2-4D8EFF?style=for-the-badge&labelColor=0D1322" alt="Release v1.2.4.2"></a>
  <img src="https://img.shields.io/badge/Windows-10%20(1809%2B)%20%2F%2011%20x64-1E293B?style=for-the-badge&logo=windows&logoColor=60A5FA&labelColor=0D1322" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/.NET%2010-Portable%20EXE-34D399?style=for-the-badge&labelColor=0D1322" alt="Portable EXE">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-F58A42?style=for-the-badge&labelColor=0D1322" alt="MIT License"></a>
  <a href="https://t.me/sexelysium"><img src="https://img.shields.io/badge/Telegram-@sexelysium-26A5E4?style=for-the-badge&logo=telegram&logoColor=white&labelColor=0D1322" alt="Telegram Sexelysium"></a>
</p>

<p align="center">
  <b>AGDNS</b> — портативная open-source утилита для Windows x64, которая замеряет DNS/DoH-профили, включает точечное разрешение имён <b>только</b> для Antigravity, Gemini и выбранных сервисов Google, автоматически настраивает 16 браузеров без MITM/Root CA и снимает локальную проверку региона в клиентах Antigravity.<br>
  Остальной трафик компьютера продолжает идти напрямую стандартными средствами Windows.
</p>

<p align="center">
  <b>Русский</b> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <a href="#что-нового-в-124">Новое в 1.2.4</a> ·
  <a href="#поддерживаемые-сервисы-и-область-действия">Сервисы</a> ·
  <a href="#обратимый-browser-inject-16-браузеров">Browser Inject</a> ·
  <a href="#dnsdoh-профили">Профили</a> ·
  <a href="#встроенный-патчер">Патчер</a> ·
  <a href="#диагностика-и-конфликты">Диагностика</a> ·
  <a href="#установка-и-начало-работы">Установка</a> ·
  <a href="#сборка-из-исходного-кода">Сборка</a>
</p>

<p align="center">
  <img src="assets/brand/readme-showcase-1.2.4-ru.png" alt="Интерфейс AGDNS 1.2.4: вкладка Мост, оверлей Browser Inject и встроенный Патчер" width="100%">
</p>
<p align="center"><sub>Нативный интерфейс AGDNS 1.2.4 со встроенным шрифтом <b>AGDNS Sans</b>: управление мостом и 5 сервисами, обратимая автонастройка браузеров и встроенный патчер клиентов.</sub></p>

---

## Что нового в 1.2.4

> [!TIP]
> Главный фокус **AGDNS 1.2.4** — надёжная работа **Gemini, AI Studio, Antigravity Web, NotebookLM, DeepMind и сервисов Google в браузере** в один клик, без глобального отключения защиты браузера, без MITM и без Root CA.

| Направление | Что появилось в 1.2.4 |
| --- | --- |
| **Обратимый Browser Inject** | Диагностика **16 браузеров Windows** (включая несколько установок Firefox через `CityHash64` и встроенные VPN) + автонастройка в 1 клик с fail-closed защитой чужих GPO и автооткатом при отключении моста. |
| **14 суффиксных зон Google / AI** | Область «Браузер» расширена с 5 до **14 зон** (`.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net`). |
| **Честный статус «Браузер» и `AGDNS Sans`** | Зелёная галочка ✓ на плитке «Браузер» появляется только при подтверждённом NRPT/hosts и отсутствии обхода Secure DNS; внедрена встроенная типографика **`AGDNS Sans`** (SIL OFL 1.1) с полной выверкой на 96–192 DPI (RU/EN). |

---

## Зачем нужен AGDNS

Когда доступ к Antigravity, Gemini или сервисам Google ограничен по региону или на уровне DNS, заворачивать весь трафик ПК через VPN неудобно — падают локальные ресурсы и растёт задержка.

**AGDNS работает точечно:**

- Создаёт **выборочные правила Windows NRPT** (Name Resolution Policy Table) исключительно для доменов выбранных сервисов и привязывает их к проверенному DNS-over-HTTPS (DoH) провайдеру.
- На **Windows 10** без системного DoH использует NRPT Plain DNS с автоматическим переходом в ограниченный запасной режим `hosts` (`DoH + TLS`) при недоступности порта 53.
- Устраняет обход моста браузерным Secure DNS через **обратимый Browser Policy Inject** (без MITM, без Root CA и без перехвата 100% трафика).
- Включает **независимый встроенный патчер** для снятия локальной проверки региона в Antigravity, Antigravity IDE и CLI (`agy`).
- Соблюдает жёсткие границы владения (`INV-01`–`INV-12`): меняет только собственные правила, делает бэкапы перед устранением конфликтов и чисто откатывает систему при отключении.

> [!NOTE]
> **Границы ответственности:** AGDNS — это **не VPN** и не гарантия доступа к аккаунту или модели. Зелёный статус моста подтверждает проверенный сетевой маршрут (DNS, TLS и браузерный контур), но не заменяет авторизацию и не снимает серверные ограничения аккаунта (`HTTP 403/500`).

---

## Поддерживаемые сервисы и область действия

Все пять переключателей на вкладке **«Мост»** независимы (должен быть выбран хотя бы один). Точный список доменов задаётся во встроенном каталоге [`src/app/profiles.json`](src/app/profiles.json):

| Переключатель в UI | CLI-флаг | Целевые домены / пространства имён NRPT | Назначение |
| --- | --- | --- | --- |
| **Antigravity** | `--antigravity` | `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com` | Основной клиент Antigravity и API |
| **Antigravity IDE** | `--ide` | Разделяет базовый набор `EffectiveCore` | Редактор Antigravity IDE |
| **CLI (`agy`)** | `--cli` | Разделяет базовый набор `EffectiveCore` | Консольный клиент `agy` |
| **Gemini Desktop** | `--gemini` / `--gemini-desktop` | `gemini.google.com`, `geminiweb-pa.clients6.google.com` | Десктопный и веб-клиент Gemini |
| **Браузер** | `--browser` | **14 зон:** `.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net` | Веб-сервисы Google / Gemini / AI Studio / Antigravity / DeepMind / NotebookLM / Jules / Labs + обратимый Browser Inject |

`Antigravity`, `Antigravity IDE` и `CLI (agy)` разделяют общий базовый набор точных доменов (`EffectiveCore`), поэтому переключение между ними не требует повторного UAC-переподключения моста и сохраняет полную обратную совместимость с журналом `1.1.0` (`JC-1`).

---

## Обратимый Browser Inject (16 браузеров)

Встроенный **Secure DNS (DoH / TRR)** в браузерах обходит системный резолвер Windows (NRPT и `hosts`). В `1.2.4` AGDNS не просто предупреждает об этом, а предлагает безопасную обратимую автонастройку прямо в оверлее **«Браузер»** (или через CLI `--browser-detect` / `--browser-inject` / `--browser-inject-rollback`):

| Семейство браузеров | Поддерживаемые браузеры | Механизм Browser Inject | Перезапуск | Откат |
| --- | --- | --- | --- | --- |
| **Chromium (политики)** | Chrome, Edge, Brave, Yandex, Vivaldi, Chromium, Thorium, Arc | Динамические ключи `HKLM\SOFTWARE\Policies\...` (`DnsOverHttpsMode = "off"`, `BuiltInDnsClientEnabled = 0`, опционально QUIC/ECH compat) | Не требуется (подхватывается через Policy Reload) | Полное удаление только созданных AGDNS значений и пустых ключей (баннер организации исчезает) |
| **Firefox / Gecko** | Firefox (Stable, Dev, Nightly, ESR — точный поиск профиля по `CityHash64`), Waterfox, Zen, LibreWolf, Floorp | **Smart Split Mode:** исключает в `network.trr.excluded-domains` только 14 зон Google/AI, сохраняя пользовательский DoH для остального интернета | Требуется перезапуск браузера | Восстановление исходного списка пользователя или полное удаление ветки политики |
| **Opera** | Opera, Opera GX, Opera Air | Атомарный патч `Local State` (`dns_over_https.mode = "off"`) **только при закрытом процессе** конкретного экземпляра, с SHA-256 бэкапом и защитой от дрейфа | Запуск после патча | Drift-safe откат по SHA-256 бэкапу |
| **Встроенные VPN** | Edge Secure Network, Opera VPN, Brave VPN, Yandex Protect / DNSCrypt | Точное обнаружение в Doctor и оверлее «Браузер» (`BROWSER_BUILTIN_VPN_ACTIVE`) с понятной подсказкой | — | Не отключаются скрытно |

> **Жёсткие инварианты (`BO-01`–`BO-06`):** никакого MITM, никакого Root CA, никакого WinDivert. При наличии чужой корпоративной GPO AGDNS останавливается по принципу fail-closed (`BROWSER_POLICY_FOREIGN_CONFLICT`) и ничего не перезаписывает. При отключении моста (`--restore` / **«Отключить мост»**) все политики AGDNS откатываются автоматически.

---

## Как работает сетевой слой

```mermaid
flowchart TD
    UI["AGDNS UI / CLI\nподготовка · замер · контекст маршрута"] --> TRUST["Предпросмотр и согласие провайдера"]
    TRUST --> UAC["UAC → Engine.ps1\noperation.lock · повторная проверка"]
    UAC --> JRN["CAS-журнал state.json\nJC-1 · Generation · Owner"]
    UAC --> WIN11["Windows 11\nNRPT + системный DoH"]
    UAC --> WIN10["Windows 10 (1809+)\nNRPT Plain DNS"]
    WIN10 -. "порт 53 недоступен" .-> ALT["Запасной режим hosts\nDoH + TLS · точные хосты"]
    WIN11 --> VER["Сброс DNS-кэша и проверка\nWindows Resolver + TLS + Browser Inject"]
    WIN10 --> VER
    ALT --> VER
```

1. **Подготовка до UAC.** Без прав администратора приложение снимает снимок состояния (журнал, правила NRPT, эффективная политика, DoH-регистрации), проверяет доступность провайдера через read-only worker и фиксирует контекст маршрута.
2. **Модель доверия.** Выбранный DNS/DoH-провайдер получает запросы только для выбранных доменов и может возвращать адреса своего SNI-прокси. Проверка цепочки и отзыва TLS-сертификатов всегда остаётся включённой.
3. **Атомарное применение под UAC.** Повышенный `Engine.ps1` берёт эксклюзивную блокировку `operation.lock`, повторно проверяет провайдера и маршрут, фиксирует намерение в `state.json`, создаёт правила с меткой `AgDns:<owner>`, сбрасывает DNS-кэш и подтверждает фактические ответы резолвера Windows.
4. **Контроль маршрута и единый статус.** AGDNS отслеживает смену Wi-Fi/Ethernet и VPN-туннелей, перепроверяет активный мост при запуске и переключении сети и показывает зелёный статус (**«Мост подключён»**) только после подтверждения DNS, TLS и маршрута.

---

## DNS/DoH-профили

<p align="center">
  <img src="assets/screenshots/benchmark-ru.png" width="265" alt="Вкладка Замер: 7 основных и 10 резервных профилей DoH со шрифтом AGDNS Sans">
  &nbsp;&nbsp;
  <img src="assets/screenshots/settings-ru.png" width="265" alt="Вкладка Настройки: автозапуск, трей, анимации, выбор браузера, свои DNS-профили">
  &nbsp;&nbsp;
  <img src="assets/screenshots/info-ru.png" width="265" alt="Вкладка Инфо: версия 1.2.4, офлайн-история изменений, проверка обновлений GitHub">
</p>
<p align="center"><sub>Замер DNS/DoH-профилей (7 основных + 10 резервных), Настройки со своими профилями и вкладка «Инфо» с офлайн-историей изменений.</sub></p>

### Встроенный каталог (`2026.12.16.1`)

- **Основной пул (7 профилей):**
  - **5 стандартных (Tier A):** `dns.malw.link` *(по умолчанию)*, `dns.bezmezhau.com`, `free.pereval.top`, `sync.bezmezhau.com`, `pereval.portbuddy.tech`;
  - **2 экспериментальных (Tier B):** `luma.dagami.ru`, `dns.magicdns.ru`.
- **Резервный пул (10 профилей Tier B, раскрывается отдельно):** `dns.zapret.moe`, `dns.dagami.ru`, `ad.dagami.ru`, `api.magicinfo.art`, `dns.magicdns.ru-8443`, `api.magicinfo.art-8443`, `api.magicinfo.art-rpc`, `5u35p8m9i7.cloudflare-gateway.com`, `doh.dagami.ru-2053`, `doh.dagami.ru`.
- **Умный замер и автооткат:** бюджет 10 с (`MaxParallel = 4`), разделение DoH / TLS / HTTP, автоматическое понижение профилей с Google `/sorry` и `HTTP 429`, трёхступенчатый failover (**Top-3 → Основной пул → Резервный пул**).

<details>
<summary>Выведенные профили (retired, 13 записей) и пользовательские DoH-профили</summary>

- **Retired (`13` записей):** `xbox-dns.ru`, `dns.comss.one`, `dns.dns-ai.ru`, `cf.dns-ai.ru`, `dns.wlrus.cfd`, `d.webshiftvpn.ru`, узлы `geohide.ru` / `astracat` / `dns.commonnet.work`. Идентификаторы не переиспользуются; ранее подключённый мост на таком профиле остаётся видимым и корректно отключается.
- **Свои DNS/DoH-профили:** добавляются в **Настройки → Свои DNS-профили** или через CLI (`--custom-profile-list`, `--custom-profile-add`, `--custom-profile-remove`, `--custom-profile-test`, `--custom-profile-export`, `--custom-profile-import`, `--custom-profile-reset`). Хранятся локально в `%LOCALAPPDATA%\AntigravityDnsUnlocker\custom-profiles.json` (до 32 профилей, только `https://` с доменным именем и 0–4 публичных IPv4-пина).

</details>

---

## Встроенный патчер

Вкладка **«Патч»** (и CLI `--patcher-*`) снимает локальную клиентскую проверку региона независимо от DNS-моста:

- **Три независимые цели:**
  - **Antigravity** (`resources\bin\language_server*.exe`, полное 4-сайтовое правило `antigravity-ls-region-241-x64` для `2.40+/2.41+` и универсальное запасное `antigravity-ls-field-rename` для будущих обновлений);
  - **Antigravity IDE** (`resources\app\out\main.js`, основное правило `antigravity-ide-region-js` + запасное `antigravity-ide-ineligible-js`, определение версии по `product.json` и очистка Electron JS-кэшей с учётом `nameShort`);
  - **CLI (`agy`)** (`agy.exe`, полное 6-сайтовое правило `agy-cli-region-1530-x64` для `1.5.30+/1.5.31+` + универсальное запасное `agy-cli-field-rename`, автоматическая синхронизация парных копий `~/.gemini/bin/agy.exe` и `%LOCALAPPDATA%\agy\bin\agy.exe`).
- **Безопасность, предпроверка процессов и изоляция:** перед применением и восстановлением проверяет запущенные процессы Antigravity (Desktop/Electron, `language_server`, IDE, `agy`, установщик) и предлагает мягкое закрытие, повторную проверку или отмену, не трогая AGDNS и сторонние программы. Не затрагивает NRPT, DoH и `hosts`. Данные хранятся в `%ProgramData%\AntigravityDnsUnlocker\patcher\` (`patcher-journal.json` с CAS, `patcher.lock`, SHA-256 бэкапы оригиналов с отображением пути и проверкой целостности перед откатом). Поддерживает **«Анализ»** (`Dry-Run`), отклоняет симлинки/reparse points, использует потоковый SHA-256 для тяжёлых бинарников `268+ МиБ` и работает строго fail-closed на неизвестных сборках (`NoVerifiedRuleForBuild`).
- **Ограничения:** модификация подписанных файлов снимает их подпись Authenticode до момента отката оригинала; при обновлении клиента статус переходит в `StaleAfterUpdate`; патчер не обходит серверные `HTTP 403/500` и ограничения аккаунта.

---

## Диагностика и конфликты

<p align="center">
  <img src="assets/screenshots/diagnostics-ru.png" width="275" alt="10-слойная диагностика Doctor: чужие NRPT-правила, порт 53, Secure DNS браузера, сеть и журнал">
  &nbsp;&nbsp;
  <img src="assets/screenshots/browser-inject-ru.png" width="275" alt="Оверлей Browser Inject: диагностика Secure DNS и автонастройка браузеров в один клик">
  &nbsp;&nbsp;
  <img src="assets/screenshots/conflicts-ru.png" width="295" alt="Диалог устранения сетевых конфликтов с планом действий и резервным копированием">
</p>
<p align="center"><sub>10-слойная диагностика Doctor, оверлей обратимой автонастройки Browser Inject и диалог устранения сетевых конфликтов с предварительным бэкапом.</sub></p>

- **Послойная диагностика L1–L5 и 10-слойный Doctor (`F6`):** разделяет DoH/DNS (**L1**), политику Windows (**L2**), TLS SNI (**L3**) и HTTP-ответы (**L4**, включая `/sorry` антибот, `HTTP 429` и рассогласование `IP A ≠ IP B`).
- **Активное разрешение конфликтов («Устранить…»):** показывает план действий до UAC и сохраняет бэкапы (`conflict-backup.json` / `conflict-user-backup.json`) с автоматическим откатом при отключении моста.
- **Логи и отчёт для поддержки:** автоматически маскирует токены, ключи API, пароли, имя пользователя Windows и названия своих профилей; никогда не отправляет данные автоматически.

| Компонент / ПО | Как взаимодействует с AGDNS | Что делает AGDNS |
| --- | --- | --- |
| **Secure DNS / VPN браузера** | Обходит системный резолвер Windows (NRPT и `hosts`) | Диагностирует 16 браузеров и по согласию применяет обратимый Browser Policy Inject (без MITM/Root CA, автооткат при отключении) |
| **VPN / TUN** (AmneziaVPN, Mihomo, sing-tun, WARP) | Перехватывает DNS/трафик; kill switch блокирует внешний DoH | Детектирует `Tunnel`-адаптер и kill switch; предлагает запасной режим `hosts` (`DoH + TLS`) без отключения kill switch |
| **Zapret / Zapret 2** (`winws.exe` / `winws2.exe`) | Может мешать HTTPS/DoH к DNS-провайдеру | По согласию добавляет домены/IP провайдера в `exclude-user` через WAL-транзакции с бэкапом и поддержкой UAC |
| **Windows Firewall** | `DefaultOutboundAction=Block` блокирует DoH (443) / DNS (53) | По согласию добавляет точечные Allow-правила; явные сторонние Block-правила (`HardPolicy`) не трогает |
| **GPO NRPT и локальные прокси** | Перехватывают домены или ведут на мёртвый `127.0.0.1` | Выявляет `NRPT_GPO_CONFLICT` / `DEAD_LOCAL_PROXY` / `AG_UNLOCKER_NRPT_V2` и очищает только по согласию с бэкапом |

---

## Безопасность, восстановление и откат

Инженерные гарантии зафиксированы в [`src/OWNERSHIP.md`](src/OWNERSHIP.md) (`INV-01`–`INV-12`):

- **Единственный writer и доказанное владение:** системную политику DNS меняет только повышенный `Engine.ps1` под `operation.lock` (`SYSTEM`/`Administrators`). При отключении удаляются только правила, подтверждённые тегом `AgDns:<owner>`, журналом и fingerprint полей; чужие правила и пользовательские строки `hosts` неприкосновенны.
- **CAS-журнал и защита от сбоев:** `state.json` пишется атомарно с SHA-256 CAS и монотонной `Generation`; повреждённые журналы обрабатываются fail-closed.
- **Целостность скриптов и процесса:** встроенные скрипты проверяются по ACL, reparse points и SHA-256 перед каждым запуском PowerShell; `CheckRunningImage` сверяет EXE на диске с образом процесса.
- **Аварийное восстановление:** `--restore`, `--browser-inject-rollback`, `--recovery-instructions -` и встроенный `EmergencyRestore.ps1` (`--export-scripts`).

---

## Установка и начало работы

> **Требования:** Windows 11 x64 или Windows 10 x64 (`1809+`), PowerShell 5.1, службы CIM/WMI и `Dnscache`. Среда **.NET 10 Windows Desktop уже встроена в EXE** — ничего доустанавливать не нужно.

Версия [`v1.2.4.2`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.2) доступна как портативный `AGDNS-1.2.4.2-win-x64.exe` и архив `AGDNS-1.2.4.2-win-x64.zip`.

### Первый запуск

1. Скачайте EXE (или ZIP) со страницы релиза и сверьте контрольную сумму с `SHA256SUMS.txt` из релиза:
   ```powershell
   Get-FileHash .\AGDNS-1.2.4.2-win-x64.exe -Algorithm SHA256
   ```
2. Если скачивали ZIP — обязательно распакуйте его в постоянную папку, доступную для записи (например, `D:\Tools\AGDNS\`).
3. При первом запуске Windows SmartScreen может показать предупреждение (файл без платной подписи Authenticode): нажмите **«Подробнее»** → **«Выполнить в любом случае»**.
4. На вкладке **«Замер»** проверьте доступные DoH-профили (7 основных + 10 резервных, либо добавьте свой в **Настройках → Свои DNS-профили**).
5. На вкладке **«Мост»** выберите провайдера и нужные сервисы (`Antigravity`, `Antigravity IDE`, `CLI (agy)`, `Gemini Desktop`, `Браузер`), нажмите **«Подключить мост»** и подтвердите UAC.
6. Если включён **«Браузер»** и обнаружен Secure DNS — нажмите **«Автонастройка»** в оверлее браузера, чтобы получить зелёную галочку ✓. При необходимости откройте **«Патч»**, выполните **«Анализ»** (`Dry-Run`) и примените патч.

### Обновление и корректное удаление

- **Переход с `1.2.0`–`1.2.4.1` на `1.2.4.2`:** скачайте и проверьте `AGDNS-1.2.4.2-win-x64.exe` (или обновитесь во вкладке **«Инфо»**). Начиная с `1.2.4.2` автообновление проверяет релизы каждые 6 часов с `ETag` и резервным `github.com` web fallback (работает даже при лимите GitHub API `403`/`429`), а в **Настройках → Канал обновлений** можно включить канал **«Бета»** ([подробное руководство](docs/BETA_AND_UPDATES_GUIDE.md)). Если на `1.2.4` применялся патч Antigravity/CLI, откройте **«Патч»** и выполните **«Восстановить оригинал» → «Применить патч»**. При ручной замене отключите мост в старой версии, выйдите через трей и замените EXE.
- **С `1.1.0`:** отключите мост в `1.1.0`, дождитесь восстановления, выйдите из трея и замените EXE вручную.
- **Полное удаление:** нажмите **«Отключить мост»** (правила Windows и политики Browser Inject откатятся автоматически) → при необходимости откатите патч на вкладке **«Патч»** → выключите автозапуск в **«Настройках»** → выйдите из трея → удалите EXE. **Не удаляйте** `%ProgramData%\AntigravityDnsUnlocker\state.json` вручную при активном мосте.

<details>
<summary>Известные ограничения (SmartScreen, публичные DoH, Win10, защищённые каталоги)</summary>

- **Цифровая подпись Authenticode (`NotSigned`):** `AGDNS.exe` не подписан платным сертификатом Authenticode, поэтому Windows SmartScreen может показать предупреждение при первом запуске. Проверяйте `SHA256SUMS.txt` или собирайте воспроизводимо из исходников ([`docs/RELEASE_SIGNING_GUIDE.md`](docs/RELEASE_SIGNING_GUIDE.md)).
- **Публичные SmartDNS-провайдеры:** доступность бесплатных DoH-узлов и антибот-проверки Google (`/sorry`) зависят от сети и оператора. При деградации используйте свой DoH-профиль в **Настройках → Свои DNS-профили**.
- **Платформа (Windows 10 / ARM64):** целевые ОС — Windows 11 x64 и Windows 10 x64 (`1809+`); ARM64 не поддерживается. Ветки Windows 10 (Plain DNS NRPT и `ALT_HOSTS_ACTIVE`) покрыты автоматическими офлайн-тестами.
- **Защищённые каталоги:** если `AGDNS.exe` лежит в `C:\Program Files\...` или папке без прав записи (`TARGET_NOT_WRITABLE`), встроенное автообновление скачивает и проверяет сборку по `SHA-256` внутри приложения и предлагает сохранить проверенный `AGDNS.exe` в выбранную папку.
- **Исключённые компоненты:** тестовый стенд и экспериментальный брокер исключены из Release EXE (`exit 3`).

</details>

---

## Сборка из исходного кода

Требуются **Windows 10/11 x64**, **Windows PowerShell 5.1** и **.NET SDK 10.0.402** (или более новый patch линейки `10.0.4xx` согласно [`global.json`](global.json)). Сторонних NuGet-пакетов проект не использует.

```powershell
# Сборка Release portable EXE (win-x64, self-contained, single-file)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\app\Build.ps1

# Проверка версии и целостности встроенных скриптов
.\src\.work\build\AGDNS.exe --version | Out-Host
.\src\.work\build\AGDNS.exe --verify-scripts | Out-Host
```

Результат сборки записывается в `src\.work\build\AGDNS.exe`. Для `1.2.4` сборка детерминирована (`Deterministic=true`, `PathMap`) и использует `PublishTrimmed=true`, `TrimMode=full` (с сохранением корневой сборки приложения), `SatelliteResourceLanguages=en;ru`, сжатие single-file и селективный ReadyToRun (`PublishReadyToRun=true`, `PublishReadyToRunComposite=false` для горячих сборок запуска).

```powershell
# Офлайн-проверки (без прав администратора)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode FAST
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD

# Диагностика и просмотр состояния через CLI (только чтение)
.\src\.work\build\AGDNS.exe --profiles-list | Out-Host
.\src\.work\build\AGDNS.exe --custom-profile-list | Out-Host
.\src\.work\build\AGDNS.exe --doctor | Out-Host
.\src\.work\build\AGDNS.exe --browser-detect | Out-Host
.\src\.work\build\AGDNS.exe --benchmark --no-history | Out-Host
.\src\.work\build\AGDNS.exe --patcher-scan | Out-Host
```

Подробнее о сборке, воспроизводимости, упаковке ZIP и проверках — в [`docs/BUILD.md`](docs/BUILD.md) и [`docs/TESTING.md`](docs/TESTING.md).

---

## История версий

| Версия | Дата | Ключевые изменения |
| --- | --- | --- |
| **1.2.4.2** | 2026-12-16 | Автообновление в 1 клик (плашка `UpdateBanner`, проверка каждые 6 ч, резервный `github.com` web fallback без лимитов API, сохранение проверенного EXE для защищённых папок), канал **«Релиз / Бета»** (GitHub Pre-Release основного репозитория + возврат Бета → Релиз), фиксы NRPT/DoH-гонок, `Browser Inject` UAC, ротирующихся SNI-пулов и диагностики `Doctor` (`IPv6`, `cloudcode-pa`) ([заметки](docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md), [гайд по бета-каналу](docs/BETA_AND_UPDATES_GUIDE.md)). |
| **1.2.4.1** | 2026-12-16 | Устойчивый патчер для **Antigravity 2.41+**, **IDE** и **CLI (`agy` 1.5.30+)** с универсальными запасными правилами, предпроверка запущенных процессов перед патчем/откатом, прозрачные SHA-256 бэкапы, обезличенная диагностика ошибок и защита portable-запуска (ZIP/UNC/read-only, `%LOCALAPPDATA%` fallback, мониторы, локаль) ([v1.2.4.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.1), [заметки](docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md)). |
| **1.2.4** | 2026-12-14 | Обратимый **Browser Policy Inject** для 16 браузеров Windows (Chromium HKLM, Firefox Smart Split + `CityHash64`, Opera closed-process atomic `Local State`, встроенные VPN), **14 зон Google/AI**, честная зелёная галочка «Браузер», встроенный шрифт **`AGDNS Sans`** (SIL OFL 1.1) и полировка UI на 96–192 DPI ([v1.2.4](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4), [заметки](docs/v1.2.4/RELEASE_NOTES_1.2.4.md)). |
| **1.2.3** | 2026-12-13 | Устойчивые fail-closed сигнатуры патчера для Antigravity `2.40+` и CLI (`agy`) `1.5.30+`, мгновенное обновление статуса, прогрессивный скан 230–300 МБ, поддержка `Google LLC` от админа, кросс-ПК автопоиск и исправление обновлений GitHub ([v1.2.3](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3)). |
| **1.2.2** | 2026-12-09 | Каталог из 17 проверенных профилей (7 + 10), свои DNS/DoH-профили, диагностика L1–L5 с `/sorry` и `429`, CLI `1.5.25+`, Zapret WAL, обновлённая вкладка «Инфо» и `0%` CPU в простое ([v1.2.2](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.2), [заметки](docs/v1.2.2/RELEASE_NOTES_1.2.2.md)). |
| **1.2.1** | 2026-12-04 | Единый статус `BridgeVerified` и трей, патчер IDE 2.9+ и `CLI (agy --hub)`, фиксы откатов NRPT/`hosts`/Firewall, Zapret 2 и trimmed + selective R2R сборка ([v1.2.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.1)). |
| **1.2.0** | 2026-12-02 | Встроенный патчер (Antigravity / IDE / CLI), трёхступенчатый failover, активное разрешение конфликтов, `hosts` fallback, Windows 10 (1809+), 5-вкладочный UI ([v1.2.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.0)). |
| **1.1.0** | 2026-10-26 | Переименование в AGDNS, независимые сервисы, Doctor, журнал Schema 2, повышенный автозапуск, экспорт/импорт конфигурации ([v1.1.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.1.0)). |
| **1.0.0** | 2026-10-15 | Первый публичный релиз: выборочный NRPT/DoH-мост, замер провайдеров, трей, автозапуск, RU/EN ([v1.0.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.0.0)). |

---

## Документация

| Для пользователей | Для разработчиков и аудиторов |
| --- | --- |
| [English README](README.en.md) | [Индекс документации](docs/INDEX.md) |
| [История изменений (CHANGELOG)](CHANGELOG.md) | [Архитектура и карта файлов](docs/ARCHITECTURE.md) |
| [Заметки к релизу 1.2.4.2](docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md) · [1.2.4.1](docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md) · [1.2.4](docs/v1.2.4/RELEASE_NOTES_1.2.4.md) | [Инварианты владения и состояния моста](src/OWNERSHIP.md) |
| [Автообновления и бета-канал](docs/BETA_AND_UPDATES_GUIDE.md) | [CLI, пути и переменные окружения](docs/INTERFACES.md) |
| [Проверка целостности и подписей](docs/RELEASE_SIGNING_GUIDE.md) | [Сборка и упаковка](docs/BUILD.md) · [Тестирование](docs/TESTING.md) |
| [Политика безопасности](SECURITY.md) | [Спецификация Browser Inject 1.2.4](docs/v1.2.4/PATCH_1_2_4_BROWSER_INJECT_SPEC.md) |
| [Идентификаторы совместимости](docs/COMPATIBILITY-IDENTIFIERS.md) | [Контракты модулей: Assisted](src/ASSISTED.md) · [Catalog](src/CATALOG.md) · [Probes](src/SCENARIO-PROBES.md) |
| [Источники и сторонние лицензии](docs/ATTRIBUTION.md) | — |

---

## Лицензия и ресурсы

- **Лицензия:** [MIT License](LICENSE). Программа предоставляется «как есть» без гарантий; проект не управляет сторонними DNS-провайдерами и доступностью внешних сервисов.
- **Репозиторий и трекер задач:** [GitHub](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS) · [Сообщить об ошибке](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/issues/new/choose) · [Безопасность](SECURITY.md)
- **Новости и обновления проекта:** [Telegram — Sexelysium](https://t.me/sexelysium)
