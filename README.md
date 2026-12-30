<p align="center">
  <img src="assets/brand/readme-hero-1.2.5-ru.png" alt="AGDNS 1.2.5 — выборочный DNS/DoH-мост, встроенный патчер, Browser Inject и локальный бета-центр для Windows 10/11 x64" width="100%">
</p>

<p align="center">
  <a href="https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/latest"><img src="https://img.shields.io/badge/stable-v1.2.5.1-4D8EFF?style=for-the-badge&labelColor=0D1322" alt="Stable v1.2.5.1"></a>
  <img src="https://img.shields.io/badge/Windows-10%20(1809%2B)%20%2F%2011%20x64-1E293B?style=for-the-badge&logo=windows&logoColor=60A5FA&labelColor=0D1322" alt="Windows 10/11 x64">
  <img src="https://img.shields.io/badge/.NET%2010-Portable%20EXE-34D399?style=for-the-badge&labelColor=0D1322" alt="Portable EXE">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-F58A42?style=for-the-badge&labelColor=0D1322" alt="MIT License"></a>
  <a href="https://t.me/sexelysium"><img src="https://img.shields.io/badge/Telegram-@sexelysium-26A5E4?style=for-the-badge&logo=telegram&logoColor=white&labelColor=0D1322" alt="Telegram Sexelysium"></a>
</p>

<p align="center">
  <b>AGDNS</b> — портативная утилита Windows x64 для замера DNS/DoH, настройки разрешения выбранных доменов в Windows, диагностики 16 семейств браузеров и проверки установок Antigravity.<br>
  Политики выбранного браузера могут затронуть все сайты. Проверьте область действия до применения.
</p>

<p align="center">
  <b>Русский</b> · <a href="README.en.md">English</a>
</p>

<p align="center">
  <a href="#что-нового-в-1251">Новое в 1.2.5.1</a> ·
  <a href="#поддерживаемые-сервисы-и-область-действия">Сервисы</a> ·
  <a href="#диагностика-браузеров-и-browser-inject">Browser Inject</a> ·
  <a href="#dnsdoh-профили">Профили</a> ·
  <a href="#встроенный-патчер">Патчер</a> ·
  <a href="#диагностика-и-конфликты">Диагностика</a> ·
  <a href="#установка-и-начало-работы">Установка</a> ·
  <a href="#сборка-из-исходного-кода">Сборка</a>
</p>

<p align="center">
  <img src="assets/brand/readme-showcase-1.2.5-ru.png" alt="Интерфейс AGDNS 1.2.5: вкладка Мост, встроенный Патчер и Настройки с локальным бета-центром" width="100%">
</p>
<p align="center"><sub>Нативный интерфейс AGDNS 1.2.5 со встроенным шрифтом <b>AGDNS Sans</b>: управление мостом и 5 сервисами, встроенный патчер клиентов (включая CLI agy 1.6.4+) и Настройки с локальным бета-центром.</sub></p>

---

## Что нового в 1.2.5.1

> **Выпуск 1.2.5.1 (30.12.2026).** Каталог DNS `2026.12.28.1` (5 основных + 7 резервных, наблюдения от 28.12.2026) и hotfix `H01`–`H60+`. [Заметки к 1.2.5.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5.1/RELEASE_NOTES_1.2.5.1.md).

- Добавлен официальный резервный RU-релей **`ru.magicdns.ru`** (`170.168.16.84`, `P31`) в экспериментальный резерв (`8/8` HTTP/2 OK, `gemini/app` → HTTP 200, без `AAAA`/`HTTPS`).
- Полностью удалены исключённые ненадёжные DNS-записи из встроенного каталога (исторические слоты `P5`/`P14` не переиспользуются); обновлены `retired` (`17`) и `pending` (`14`, добавлены отклонённые `dns.keyoneday.ru` и `dns.gonestore.ru`). У всех 12 активных профилей уровень `LIMITED_EVIDENCE`.
- **Hotfix `H01`–`H60+`:** укрепление бета-центра и диагностики (`LastWriteError`, `LastOk`/`LastRefusal`, скраббинг отчётов, фокус `H46`), удержание предупреждения остановки при `SaveFailed` (`H14`), исправление дубля ключа в `Lang.cs`, усиление `PatcherJournal` (reparse/`*.agdns.prev`/ограниченные чтения), dirty-switch и 192 DPI `lblStatus` в `CustomProfilesForm`, доступность `DarkListBox` и общие пути `H40`.
- **Внимание:** сертификат **`dns.malw.link` (`P1`)** истекает **`08.01.2027`** (профиль оставлен в резерве на решение владельца).
- **Статус проверок:** для `1.2.5.1` нет статуса `VERIFIED`. Выполнены `Ownership.Doc.Tests.ps1` (`PASS 6`, `140` кодов), проверка `Lang.cs` (`1405` пар, `0` дублей), read-only CLI-пробы, свежий целевой `--ui-smoke 4/4` (`ru`/`en` × `96/192` DPI, дополняющий `10/10` `ui-final` H51) и Playwright H50 (`6/6`). `--self-test`, `FAST`, `STANDARD` и `run_engine_ps_tests.ps1` ожидают одноразовый изолированный non-admin профиль или CI (`WAIT`).

## Что нового в 1.2.5

> **Выпуск 1.2.5 (25.12.2026).** В разделе **Настройки → Бета-функции** можно включать эксперименты по одному. AGDNS получает только стабильные обновления.

| Направление | Что появилось в 1.2.5 |
| --- | --- |
| **Локальные бета-функции** | По умолчанию выключены, разбиты на **Безопасные** и **Для опытных**. Нажмите **Настроить и проверить**, чтобы выбрать серверы, проверить подключение или сохранить отчёт. Предупреждение о прямом подключении скрыто при выключенном общем переключателе. Эксперимент браузерного расширения отложен (в центре доступен только раздел **Прежние установки** для удаления файлов и отвязки). [Что включать и как отключить](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BETA_AND_UPDATES_GUIDE.md). |
| **Патчер** | Полная поддержка **CLI (`agy`) 1.6.4+** (варианты выравнивающих NOP Go `rcx-nop1..nop8`, все 6 участков `agy-cli-region-1530-x64` без перехода на запасное переименование поля), безопасное чтение версии подписанного `Google LLC` `agy.exe` через подтверждённый не-повышенный Medium-IL токен (связанный UAC-токен / `SAFER`) даже при запуске AGDNS от имени администратора, сокращённые подписи запасных правил и последовательный фоновый скан для снижения расхода памяти. Проверка версии, файла, правила и плана всех копий (CAS по целевому SHA-256 на каждой попытке записи); запасное правило или запасная копия дают `PATCH_APPLIED_PARTIAL`. После сбоя с последующим обновлением клиента старый бэкап не записывается поверх новой сборки (`STALE_AFTER_UPDATE`); подпись `Google LLC` сама не разрешает запись на неизвестной версии. |
| **DNS ownership и откат** | Автоочистка устаревших правил при `Absent`/`Restored` подтверждает полный journal fingerprint. Сравнение DoH-шаблонов нормализует схему/хост/`:443` с сохранением регистра пути и query; откат `hosts` сохраняет смешанные строки, дубликаты и переводы строк; откат NRPT `PartialStrip` сверяет полный снимок правила. |

## Что нового в 1.2.4

> [!TIP]
> В **AGDNS 1.2.4** появились диагностика и настройка браузеров для сервисов Google.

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
- Предлагает **Browser Inject** для поддерживаемых браузеров. Проверьте охват изменений и необходимость перезапуска.
- Включает **независимый встроенный патчер** для снятия локальной проверки региона в Antigravity, Antigravity IDE и CLI (`agy`).
- Ведёт журнал владения и сохраняет резервные копии для отката. Проверьте конфликты до подтверждения изменений.

> [!NOTE]
> Статус моста отражает пройденные пробы. Доступ через браузер и работу аккаунта проверяйте отдельно.

---

## Поддерживаемые сервисы и область действия

Все пять переключателей на вкладке **«Мост»** независимы (должен быть выбран хотя бы один). Точный список доменов задаётся во встроенном каталоге [`src/app/profiles.json`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/app/profiles.json):

| Переключатель в UI | CLI-флаг | Целевые домены / пространства имён NRPT | Назначение |
| --- | --- | --- | --- |
| **Antigravity** | `--antigravity` | `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`, `aicode.googleapis.com`, `cloudcode-pa.googleapis.com` | Antigravity API |
| **Antigravity IDE** | `--ide` | Разделяет базовый набор `EffectiveCore` | Редактор Antigravity IDE |
| **CLI (`agy`)** | `--cli` | Разделяет базовый набор `EffectiveCore` | Консольный клиент `agy` |
| **Gemini Desktop** | `--gemini` / `--gemini-desktop` | `gemini.google.com`, `geminiweb-pa.clients6.google.com` | Десктопный и веб-клиент Gemini |
| **Браузер** | `--browser` | **14 зон:** `.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net` | Веб-сервисы Google / Gemini / AI Studio / Antigravity / DeepMind / NotebookLM / Jules / Labs + обратимый Browser Inject |

`Antigravity`, `Antigravity IDE` и `CLI (agy)` разделяют общий базовый набор точных доменов (`EffectiveCore`), поэтому переключение между ними не требует повторного UAC-переподключения моста и сохраняет полную обратную совместимость с журналом `1.1.0` (`JC-1`).

---

## Диагностика браузеров и Browser Inject

Secure DNS может обходить правила Windows. В каталоге 16 семейств. Для Arc доступна диагностика. У остальных 15 есть механизмы настройки с разным покрытием тестами. Перед изменениями проверьте `--browser-detect` и выбранные установки.

| Семейство браузеров | Поддерживаемые браузеры | Механизм Browser Inject | Перезапуск | Откат |
| --- | --- | --- | --- | --- |
| **Chromium** | Chrome, Edge, Brave, Яндекс, Vivaldi, Chromium, Thorium | Политика компьютера выключает DoH браузера для всех сайтов. Chromium и Thorium разделяют ключ. | Проверить политики и при необходимости перезапустить | Сверить оставшиеся политики после отката своих значений |
| **Gecko** | Firefox и Floorp через реестр, Waterfox, Zen и LibreWolf через `policies.json` | Smart Split дополняет исключения. Прямой режим отключает DoH шире. | Перезапустить | Сверить исключения и исходные политики |
| **Opera** | Opera, GX, Air | Изменение `dns_over_https.mode` в Local State | Закрыть выбранную установку перед изменением и откатом | Вернуть прежний режим с сохранением посторонних правок |
| **Встроенные VPN** | Edge Secure Network, Opera VPN, Brave VPN, Yandex Protect / DNSCrypt | Точное обнаружение в Doctor и оверлее «Браузер» (`BROWSER_BUILTIN_VPN_ACTIVE`) с понятной подсказкой | — | Не отключаются скрытно |

> Без MITM и установки корневого сертификата. Отключение моста запускает откат. Если браузер открыт, UAC отменён или политика изменилась, проверьте результат и сохраните резервную копию. Запись политики сама по себе не подтверждает доступ к сайту.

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
2. **Доверие к провайдеру.** Сетевые пробы включают DNS-запросы к сервисным и контрольным именам, в том числе `www.microsoft.com`, проверки TLS и HTTP. Провайдер может вернуть адреса своих прокси.
3. **Атомарное применение под UAC.** Повышенный `Engine.ps1` берёт эксклюзивную блокировку `operation.lock`, повторно проверяет провайдера и маршрут, фиксирует намерение в `state.json`, создаёт правила с меткой `AgDns:<owner>`, сбрасывает DNS-кэш и подтверждает фактические ответы резолвера Windows.
4. **Контроль маршрута и единый статус.** AGDNS отслеживает смену Wi-Fi/Ethernet и VPN-туннелей, перепроверяет активный мост при запуске и переключении сети и показывает зелёный статус (**«Мост подключён»**) только после подтверждения DNS, TLS и маршрута.

---

## DNS/DoH-профили

<p align="center">
  <img src="assets/screenshots/benchmark-ru.png" width="265" alt="Снимок вкладки Замер версии 1.2.5 (каталог 2026.12.24.1; в 1.2.5.1 — 5 основных и 7 резервных профилей DoH)">
  &nbsp;&nbsp;
  <img src="assets/screenshots/settings-ru.png" width="265" alt="Вкладка Настройки (версия 1.2.5): автозапуск, трей, анимации, выбор браузера, свои DNS-профили">
  &nbsp;&nbsp;
  <img src="assets/screenshots/info-ru.png" width="265" alt="Вкладка Инфо (версия 1.2.5): офлайн-история изменений, проверка обновлений GitHub">
</p>
<p align="center"><sub>Снимки интерфейса версии 1.2.5 (в каталоге 1.2.5.1 / <code>2026.12.28.1</code> добавлен 7-й резервный профиль <code>ru.magicdns.ru</code>). Вкладки «Замер», «Настройки» со своими профилями и «Инфо» с офлайн-историей изменений.</sub></p>

### Встроенный каталог (`2026.12.28.1`)

- **Основной пул (5)**
  - **3 стандартных (Tier A):** `free.pereval.top` *(по умолчанию)*, `dns.bezmezhau.com`, `sync.bezmezhau.com`;
  - **2 экспериментальных (Tier B):** `dns.magicdns.ru`, `luma.dagami.ru`.
- **Резервный пул (7 профилей разного назначения, раскрывается отдельно):** `dns.zapret.moe`, `dns.malw.link` *(в резерве из-за таймаутов SNI-прокси, утечки `AAAA` и прямого ответа Google на `aicode`/`cloudcode-pa`/`antigravity-pa`/`antigravity`)*, `pereval.portbuddy.tech` *(legacy-алиас Перевала)*, `dns.dagami.ru` *(отдельный RU-вход, `91.218.247.249`)*, `api.magicinfo.art-rpc` *(альтернативный домен и путь `/rpc`)*, `dns.magicdns.ru-8443` *(порт `:8443`)*, `ru.magicdns.ru` *(резервный RU-релей MagicDNS, `170.168.16.84`, слабее основных узлов)*.
- **Замер** в интерфейсе получает 25–65 секунд в зависимости от числа профилей. `/sorry` и HTTP 429 влияют на рейтинг. Доступность зависит от сети.

<details>
<summary>Выведенные профили (retired, 17 записей) и пользовательские DoH-профили</summary>

- **Retired (`17` записей):** `xbox-dns.ru`, `dns.comss.one`, `dns.wlrus.cfd`, `d.webshiftvpn.ru`, `5u35p8m9i7.cloudflare-gateway.com` *(урезаемый tenant-шлюз Cloudflare с таймаутами прокси и утечками `AAAA`/`HTTPS`)*, `doh.dagami.ru` и `doh.dagami.ru-2053` *(повторяющиеся TLS EOF/таймауты на `31.76.52.235`)*, дублирующие клоны `ad.dagami.ru` / `api.magicinfo.art` / `api.magicinfo.art-8443`, узлы `geohide.ru` / `astracat` / `dns.commonnet.work`. Идентификаторы не переиспользуются; ранее подключённый мост на таком профиле остаётся видимым и корректно отключается.
- **Свои DNS/DoH-профили:** добавляются в **Настройки → Свои DNS-профили** или через CLI (`--custom-profile-list`, `--custom-profile-add`, `--custom-profile-remove`, `--custom-profile-test`, `--custom-profile-export`, `--custom-profile-import`, `--custom-profile-reset`). Хранятся локально в `%LOCALAPPDATA%\AntigravityDnsUnlocker\custom-profiles.json` (до 32 профилей, только `https://` с доменным именем и 0–4 публичных IPv4-пина).

</details>

---

## Встроенный патчер

Вкладка **«Патч»** (и CLI `--patcher-*`) снимает локальную клиентскую проверку региона независимо от DNS-моста:

- **Три независимые цели:**
  - **Antigravity** (`language_server*.exe`). Проверяйте совместимость каждой сборки.
  - **Antigravity IDE** (`resources\app\out\main.js`, основное правило `antigravity-ide-region-js` + запасное `antigravity-ide-ineligible-js`, определение версии по `product.json` и очистка Electron JS-кэшей с учётом `nameShort`);
  - **CLI** (`agy.exe`). Проверьте основную установку и дополнительные копии перед продолжением.
- **Перед применением** закройте клиент, проверьте каждую цель и резервную копию. Хранилище бывает пользовательским или системным. Неизвестная версия файла отклоняется (`UnknownVersion`) даже при валидной подписи `Google LLC`. При прерывании сохраните журнал и резервные копии.
- **Ограничения**. Изменение подписанного файла нарушает его цифровую подпись. После обновления клиента резервная копия может устареть. Доступ к аккаунту или модели зависит от сервиса.

---

## Диагностика и конфликты

<p align="center">
  <img src="assets/screenshots/diagnostics-ru.png" width="275" alt="10-слойная диагностика Doctor: чужие NRPT-правила, порт 53, Secure DNS браузера, сеть и журнал">
  &nbsp;&nbsp;
  <img src="assets/screenshots/browser-inject-ru.png" width="275" alt="Оверлей Browser Inject: диагностика Secure DNS и автонастройка браузеров в один клик">
  &nbsp;&nbsp;
  <img src="assets/screenshots/conflicts-ru.png" width="295" alt="Диалог устранения сетевых конфликтов с планом действий и резервным копированием">
</p>
<p align="center"><sub>Снимки версии 1.2.5: 10-слойная диагностика Doctor, оверлей обратимой автонастройки Browser Inject и диалог устранения сетевых конфликтов с предварительным бэкапом.</sub></p>

- **Послойная диагностика L1–L5 и 10-слойный Doctor (`F6`):** разделяет DoH/DNS (**L1**), политику Windows (**L2**), TLS SNI (**L3**) и HTTP-ответы (**L4**, включая `/sorry` антибот, `HTTP 429` и рассогласование `IP A ≠ IP B`).
- **Устранение конфликтов** показывает план и использует резервные копии. Откат `hosts` сохраняет смешанные строки, дубликаты, порядок, BOM и переводы строк; откат NRPT `PartialStrip` и DoH проверяет полный снимок и регистр пути/query.
- **Поддержка**. Проверьте обезличенный отчёт перед отправкой. Исключите токены, личные пути и полные журналы.

| Компонент / ПО | Как взаимодействует с AGDNS | Что делает AGDNS |
| --- | --- | --- |
| **Secure DNS / VPN браузера** | Браузер может использовать другой резолвер | Проверить настройки и фактический маршрут после изменения |
| **VPN / TUN** (AmneziaVPN, Mihomo, sing-tun, WARP) | Перехватывает DNS/трафик; kill switch блокирует внешний DoH | Детектирует `Tunnel`-адаптер и kill switch; предлагает запасной режим `hosts` (`DoH + TLS`) без отключения kill switch |
| **Zapret / Zapret 2** (`winws.exe` / `winws2.exe`) | Может мешать HTTPS/DoH к DNS-провайдеру | По согласию добавляет домены/IP провайдера в `exclude-user` через WAL-транзакции с бэкапом и поддержкой UAC |
| **Windows Firewall** | `DefaultOutboundAction=Block` блокирует DoH (443) / DNS (53) | По согласию добавляет точечные Allow-правила; явные сторонние Block-правила (`HardPolicy`) не трогает |
| **GPO NRPT и локальные прокси** | Перехватывают домены или ведут на мёртвый `127.0.0.1` | Выявляет `NRPT_GPO_CONFLICT` / `DEAD_LOCAL_PROXY` / `AG_UNLOCKER_NRPT_V2` и очищает только по согласию с бэкапом |

---

## Безопасность, восстановление и откат

Инженерные гарантии зафиксированы в [`src/OWNERSHIP.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/OWNERSHIP.md) (`INV-01`–`INV-12`):

- **Владение DNS.** Повышенный `Engine.ps1` использует `operation.lock` и журнал для проверки принадлежности правил. Перед разрешением конфликта сохраните текущую конфигурацию. После отката проверьте сторонние правила и смешанные строки `hosts`.
- **CAS-журнал и защита от сбоев:** `state.json` пишется атомарно с SHA-256 CAS и монотонной `Generation`; повреждённые журналы обрабатываются fail-closed.
- **Целостность скриптов и процесса:** встроенные скрипты проверяются по ACL, reparse points и SHA-256 перед каждым запуском PowerShell; `CheckRunningImage` сверяет EXE на диске с образом процесса.
- **Аварийное восстановление:** `--restore`, `--browser-inject-rollback`, `--recovery-instructions -` и встроенный `EmergencyRestore.ps1` (`--export-scripts`).

---

## Установка и начало работы

> **Требования:** Windows 11 x64 или Windows 10 x64 (`1809+`), PowerShell 5.1, службы CIM/WMI и `Dnscache`. Среда **.NET 10 Windows Desktop уже встроена в EXE** — ничего доустанавливать не нужно.

Скачайте [последний стабильный выпуск](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/latest). В команде ниже укажите имя скачанного ZIP. Состав каталога в опубликованной версии может отличаться.

### Первый запуск

1. Скачайте portable ZIP и `SHA256SUMS.txt` одного выпуска. Сравните хеш ZIP со строкой этого архива. Хеш ZIP не подтверждает отдельный EXE.
   ```powershell
   Get-FileHash -LiteralPath (Read-Host 'ZIP file path') -Algorithm SHA256
   ```
2. Если скачивали ZIP — обязательно распакуйте его в постоянную папку, доступную для записи (например, `D:\Tools\AGDNS\`).
3. При несовпадении суммы или сомнениях в происхождении файла остановитесь до запуска.
4. На вкладке **«Замер»** проверьте доступные DoH-профили (5 основных + 7 резервных, либо добавьте свой в **Настройках → Свои DNS-профили**).
5. На вкладке **«Мост»** выберите провайдера и нужные сервисы (`Antigravity`, `Antigravity IDE`, `CLI (agy)`, `Gemini Desktop`, `Браузер`), нажмите **«Подключить мост»** и подтвердите UAC.
6. Для браузеров проверьте область действия и результат после перезапуска. У независимого патчера есть предварительный анализ.

### Обновление и корректное удаление

- **После публикации** проверьте стабильные обновления в «Инфо». Перед ручной заменой отключите старый мост, проверьте откат и выйдите из трея. Сохраните резервные копии патчера.
- **С `1.1.0`:** отключите мост в `1.1.0`, дождитесь восстановления, выйдите из трея и замените EXE вручную.
- **Удаление**. Выключите локальные службы, проверьте откат браузеров и моста, состояние патчера и автозапуск. Выйдите из трея до удаления EXE. Сохраняйте журналы до завершения восстановления.

<details>
<summary>Известные ограничения (SmartScreen, публичные DoH, Win10, защищённые каталоги)</summary>

- **Цифровая подпись Authenticode (`NotSigned`):** `AGDNS.exe` не подписан платным сертификатом Authenticode, поэтому Windows SmartScreen может показать предупреждение при первом запуске. Проверяйте `SHA256SUMS.txt` или собирайте воспроизводимо из исходников ([`docs/RELEASE_SIGNING_GUIDE.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/RELEASE_SIGNING_GUIDE.md)).
- **Публичные SmartDNS-провайдеры:** доступность бесплатных DoH-узлов и антибот-проверки Google (`/sorry`) зависят от сети и оператора. При деградации используйте свой DoH-профиль в **Настройках → Свои DNS-профили**.
- **Платформа (Windows 10 / ARM64):** целевые ОС — Windows 11 x64 и Windows 10 x64 (`1809+`); ARM64 не поддерживается. Ветки Windows 10 (Plain DNS NRPT и `ALT_HOSTS_ACTIVE`) покрыты автоматическими офлайн-тестами.
- **Защищённые каталоги:** если `AGDNS.exe` лежит в `C:\Program Files\...` или папке без прав записи (`TARGET_NOT_WRITABLE`), встроенное автообновление скачивает и проверяет сборку по `SHA-256` внутри приложения и предлагает сохранить проверенный `AGDNS.exe` в выбранную папку.
- **Исключённые компоненты:** тестовый стенд и экспериментальный брокер исключены из Release EXE (`exit 3`).

</details>

---

## Сборка из исходного кода

Требуются **Windows 10/11 x64**, **Windows PowerShell 5.1** и **.NET SDK 10.0.402** (или более новый patch линейки `10.0.4xx` согласно [`global.json`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/global.json)). Сторонних NuGet-пакетов проект не использует.

```powershell
# Сборка Release portable EXE (win-x64, self-contained, single-file)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\app\Build.ps1

# Проверка версии и целостности встроенных скриптов
.\src\.work\build\AGDNS.exe --version | Out-Host
.\src\.work\build\AGDNS.exe --verify-scripts | Out-Host
```

Результат сборки записывается в `src\.work\build\AGDNS.exe`. Для `1.2.5.1` сборка детерминирована (`Deterministic=true`, `PathMap`) и использует `PublishTrimmed=true`, `TrimMode=full` (с сохранением корневой сборки приложения), `SatelliteResourceLanguages=en;ru`, сжатие single-file и селективный ReadyToRun (`PublishReadyToRun=true`, `PublishReadyToRunComposite=false` для горячих сборок запуска).

```powershell
# Только в изолированном одноразовом профиле без прав администратора. См. TESTING.md.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode FAST
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\src\tools\test.ps1 -Mode STANDARD

# Диагностика. Doctor и замер выходят в сеть. Скан может очистить старые pending-маркеры.
.\src\.work\build\AGDNS.exe --profiles-list | Out-Host
.\src\.work\build\AGDNS.exe --custom-profile-list | Out-Host
.\src\.work\build\AGDNS.exe --doctor | Out-Host
.\src\.work\build\AGDNS.exe --browser-detect | Out-Host
.\src\.work\build\AGDNS.exe --benchmark --no-history | Out-Host
.\src\.work\build\AGDNS.exe --patcher-scan | Out-Host
```

Подробнее о сборке, воспроизводимости, упаковке ZIP и проверках — в [`docs/BUILD.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BUILD.md) и [`docs/TESTING.md`](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/TESTING.md).

---

## История версий

| Версия | Дата | Ключевые изменения |
| --- | --- | --- |
| **1.2.5.1** | не опубл. | Каталог DNS `2026.12.28.1` (5 + 7, `P31` `ru.magicdns.ru`, `LIMITED_EVIDENCE`, наблюдения от 28.12.2026) и локальный hotfix `H01`–`H60+` (бета-центр, H14, `Lang.cs`, `PatcherJournal`, `CustomProfilesForm`, `DarkListBox`, H40, H51). Проверки в изолированном профиле в статусе `WAIT`. [Заметки](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5.1/RELEASE_NOTES_1.2.5.1.md). |
| **1.2.5** | 2026-12-25 | Локальный бета-центр в Настройках, поддержка **CLI (`agy`) 1.6.4** (`rcx-nop1..nop8`), CAS-восстановление патчера, точечный откат `hosts`/NRPT/DoH и каталог `2026.12.24.1` (5 + 6). [Заметки](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5/RELEASE_NOTES_1.2.5.md). |
| **1.2.4.2** | 2026-12-16 | Автообновление в 1 клик (плашка `UpdateBanner`, проверка каждые 6 ч, резервный `github.com` web fallback без лимитов API, сохранение проверенного EXE для защищённых папок), канал **«Релиз / Бета»** (GitHub Pre-Release основного репозитория + возврат Бета → Релиз), фиксы NRPT/DoH-гонок, `Browser Inject` UAC, ротирующихся SNI-пулов и диагностики `Doctor` (`IPv6`, `cloudcode-pa`) ([заметки](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md)). |
| **1.2.4.1** | 2026-12-16 | Устойчивый патчер для **Antigravity 2.41+**, **IDE** и **CLI (`agy` 1.5.30+)** с универсальными запасными правилами, предпроверка запущенных процессов перед патчем/откатом, прозрачные SHA-256 бэкапы, обезличенная диагностика ошибок и защита portable-запуска (ZIP/UNC/read-only, `%LOCALAPPDATA%` fallback, мониторы, локаль) ([v1.2.4.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4.1), [заметки](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md)). |
| **1.2.4** | 2026-12-14 | Обратимый **Browser Policy Inject** для 16 браузеров Windows (Chromium HKLM, Firefox Smart Split + `CityHash64`, Opera closed-process atomic `Local State`, встроенные VPN), **14 зон Google/AI**, честная зелёная галочка «Браузер», встроенный шрифт **`AGDNS Sans`** (SIL OFL 1.1) и полировка UI на 96–192 DPI ([v1.2.4](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.4), [заметки](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.md)). |
| **1.2.3** | 2026-12-13 | Устойчивые fail-closed сигнатуры патчера для Antigravity `2.40+` и CLI (`agy`) `1.5.30+`, мгновенное обновление статуса, прогрессивный скан 230–300 МБ, поддержка `Google LLC` от админа, кросс-ПК автопоиск и исправление обновлений GitHub ([v1.2.3](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.3)). |
| **1.2.2** | 2026-12-09 | Каталог из 17 проверенных профилей (7 + 10), свои DNS/DoH-профили, диагностика L1–L5 с `/sorry` и `429`, CLI `1.5.25+`, Zapret WAL, обновлённая вкладка «Инфо» и `0%` CPU в простое ([v1.2.2](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.2), [заметки](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.2/RELEASE_NOTES_1.2.2.md)). |
| **1.2.1** | 2026-12-04 | Единый статус `BridgeVerified` и трей, патчер IDE 2.9+ и `CLI (agy --hub)`, фиксы откатов NRPT/`hosts`/Firewall, Zapret 2 и trimmed + selective R2R сборка ([v1.2.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.1)). |
| **1.2.0** | 2026-12-02 | Встроенный патчер (Antigravity / IDE / CLI), трёхступенчатый failover, активное разрешение конфликтов, `hosts` fallback, Windows 10 (1809+), 5-вкладочный UI ([v1.2.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.2.0)). |
| **1.1.0** | 2026-10-26 | Переименование в AGDNS, независимые сервисы, Doctor, журнал Schema 2, повышенный автозапуск, экспорт/импорт конфигурации ([v1.1.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.1.0)). |
| **1.0.0** | 2026-10-15 | Первый публичный релиз: выборочный NRPT/DoH-мост, замер провайдеров, трей, автозапуск, RU/EN ([v1.0.0](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/releases/tag/v1.0.0)). |

---

## Документация

| Для пользователей | Для разработчиков и аудиторов |
| --- | --- |
| [English README](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/README.en.md) | [Индекс документации](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/INDEX.md) |
| [История изменений (CHANGELOG)](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/CHANGELOG.md) | [Архитектура и карта файлов](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/ARCHITECTURE.md) |
| [Заметки к 1.2.5.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5.1/RELEASE_NOTES_1.2.5.1.md) · [1.2.5](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.5/RELEASE_NOTES_1.2.5.md) · [1.2.4.2](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.2.md) · [1.2.4.1](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.1.md) · [1.2.4](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/RELEASE_NOTES_1.2.4.md) | [Инварианты владения и состояния моста](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/OWNERSHIP.md) |
| [Обновления и бета-функции](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BETA_AND_UPDATES_GUIDE.md) | [CLI, пути и переменные окружения](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/INTERFACES.md) |
| [Проверка целостности и подписей](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/RELEASE_SIGNING_GUIDE.md) | [Сборка и упаковка](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/BUILD.md) · [Тестирование](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/TESTING.md) |
| [Политика безопасности](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/SECURITY.md) | [Спецификация Browser Inject 1.2.4](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/v1.2.4/PATCH_1_2_4_BROWSER_INJECT_SPEC.md) |
| [Идентификаторы совместимости](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/COMPATIBILITY-IDENTIFIERS.md) | [Контракты модулей: Assisted](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/ASSISTED.md) · [Catalog](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/CATALOG.md) · [Probes](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/src/SCENARIO-PROBES.md) |
| [Источники и сторонние лицензии](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/docs/ATTRIBUTION.md) | — |

---

## Лицензия и ресурсы

- **Лицензия:** [MIT License](LICENSE). Программа предоставляется «как есть» без гарантий; проект не управляет сторонними DNS-провайдерами и доступностью внешних сервисов.
- **Репозиторий и трекер задач:** [GitHub](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS) · [Сообщить об ошибке](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/issues/new/choose) · [Безопасность](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/SECURITY.md)
- **Новости и обновления проекта:** [Telegram — Sexelysium](https://t.me/sexelysium)
