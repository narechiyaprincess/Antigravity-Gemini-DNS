# Каталог доменов Google, Gemini, AI Studio и Antigravity для AGDNS 1.2.4

Дата сверки и живых DoH-проб: **14 декабря 2026 года**  
Источники перекрёстной сверки:
1. `amak-tech/pereval` (`services.yaml` — 151 домен в блоках Google Gemini / AI Studio / NotebookLM / Jules / Flow / Antigravity / Google & Firebase)
2. `ImMALWARE/dns.malw.link` (`lists/domains.txt`)
3. `v2fly/domain-list-community` (`data/google-deepmind` — 58 записей, `data/google` — 662 записи)
4. `itdoginfo/allow-domains` (`Services/google_ai.lst` — 28 записей, `Services/google_play.lst` — 12 записей)
5. Живые RFC 8484 DoH-запросы (`A`, `AAAA`, `HTTPS` Type 65) к `https://free.pereval.top/dns-query` и `https://dns.bezmezhau.com/dns-query` + реальная навигация в Playwright Firefox (`response.serverAddr()`).

---

## 1. Правила сопоставления Windows NRPT (подтверждено Microsoft Learn + live Win11)

| Синтаксис `-Namespace` в `Add-DnsClientNrptRule` | Тип совпадения | Покрытие apex-домена (например `google.com`) | Покрытие поддоменов (`*.google.com`) | Применение в AGDNS |
| --- | --- | --- | --- | --- |
| **С ведущей точкой** (`.google.com`, `.google`, `.goog`) | **Suffix match** | **Да** (подтверждено Microsoft Learn и живым тестом `antigravity.google` / `labs.google` → `144.31.159.214` через `.google`) | **Да** | Для групповых пространств `googleTargets` (профиль «Браузер») |
| **Без ведущей точки** (`gemini.google.com`, `cloudcode-pa.googleapis.com`) | **Exact FQDN match** | Только точное имя | **Нет** | Для точечных профилей `Core` и `Gemini Desktop` (и для `ALT_HOSTS`) |

> [!NOTE]
> **Ограничение `Catalog.cs`:** для точных хостов (`targets`) действует лимит каталога (`exact-host cap = 8`, проверено в `docs/ARCHITECTURE.md` и `Catalog.cs`). Суффиксы `googleTargets` начинаются с `.` и не расходуют квоту точных хостов, но увеличивают число NRPT-правил. Оптимальный набор `googleTargets` — **13–14 компактных суффиксов**, закрывающих >99% всех веб-сервисов Google AI / Gemini / Antigravity / OAuth / статики без захвата посторонних сайтов.

---

## 2. Результаты живого DoH-тестирования (14.12.2026)

| Домен | Текущее покрытие AGDNS `1.2.4` | `free.pereval.top` (`A` / `AAAA` / `HTTPS`) | `dns.bezmezhau.com` (`A` / `AAAA` / `HTTPS`) | Playwright Firefox `serverAddr()` (при текущем AGDNS `1.2.4`) | Вывод |
| --- | --- | --- | --- | --- | --- |
| `gemini.google.com` | Есть (`geminiTargets` + `.google.com`) | `144.31.159.214` / `6:-` / `H:-` | `143.20.64.55` / `6:-` / `H:-` | Через мост (на `pereval` словил `/sorry` 429 → `www.google.com`) | Покрыт |
| `aistudio.google.com` | Есть (`.google.com`) | `144.31.159.214` / `6:-` / `H:-` | `143.20.64.55` / `6:-` / `H:-` | `200 OK` via `144.31.159.214` | Покрыт |
| **`ai.google.dev`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | **МИМО МОСТА → `64.233.163.141`!** | **ДОБАВИТЬ `.google.dev`** |
| **`ai.studio`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | — | **ДОБАВИТЬ `.ai.studio`** |
| **`ai.dev`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | `216.239.32.29` / `6:-` / `H:-` | — | **ДОБАВИТЬ `.ai.dev`** |
| **`deepmind.com`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | Редирект на `deepmind.google` (`144.31.159.214`) | **ДОБАВИТЬ `.deepmind.com`** |
| `deepmind.google` | Есть (`.google`) | `144.31.159.214` / `6:-` / `H:-` | `143.20.64.55` / `6:-` / `H:-` | `200 OK` via `144.31.159.214` | Покрыт |
| `antigravity.google` | Только с `--browser` (`.google`) | `144.31.159.214` / `6:-` / `H:-` | `143.20.64.55` / `6:-` / `H:-` | `200 OK` via `144.31.159.214` | Покрыт в Browser; рассмотреть в Core |
| **`antigravity-unleash.goog`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | — | **ДОБАВИТЬ `.goog`** (+ точный в Core) |
| **`scf.usercontent.goog`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | — | **ДОБАВИТЬ `.goog`** |
| **`o.pki.goog`** | **НЕТ!** | `173.194.222.94` / `6:Y` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | — | **ДОБАВИТЬ `.goog`** (также в `malw.link`) |
| **`stitch.withgoogle.com`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | — | **ДОБАВИТЬ `.withgoogle.com`** |
| **`aitestkitchen.withgoogle.com`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | — | **ДОБАВИТЬ `.withgoogle.com`** |
| **`cloudcode-pa.googleapis.com`** | Только с `--browser` (`.googleapis.com`) | **`144.31.159.214`** / `6:-` / `H:-` | **`31.58.216.201`** / `6:-` / `H:-` | — | **ДОБАВИТЬ в Core `targets`!** |
| **`antigravity-pa.googleapis.com`** | Только с `--browser` (`.googleapis.com`) | **`144.31.159.214`** / `6:-` / `H:-` | **`143.20.64.55`** / `6:-` / `H:-` | — | **ДОБАВИТЬ в Core `targets`!** |
| `daily-cloudcode-pa.googleapis.com` | Есть (`targets`) | `144.31.159.214` / `6:-` / `H:-` | `31.58.216.201` / `6:-` / `H:-` | — | Покрыт |
| `notebooklm.google.com` | Есть (`.google.com`) | `144.31.159.214` / `6:-` / `H:-` | `143.20.64.55` / `6:-` / `H:-` | — | Покрыт |
| `jules.google` / `flow.google` / `labs.google` | Есть (`.google`) | `144.31.159.214` / `6:-` / `H:-` | `143.20.64.55` / `6:-` / `H:-` | — | Покрыт |
| `lh3.googleusercontent.com` | Есть (`.googleusercontent.com`) | `144.31.159.214` / `6:-` / `H:-` | `142.251.151.13` / `6:-` / `H:-` | — | Покрыт |
| `gemini.gstatic.com` | Есть (`.gstatic.com`) | `144.31.159.214` / `6:-` / `H:-` | `143.20.64.55` / `6:-` / `H:-` | — | Покрыт |
| **`antigravity-auto-updater-974169037036.us-central1.run.app`** | **НЕТ!** | **`144.31.159.214`** / `6:-` / `H:-` | `34.143.74.2` / `6:-` / `H:-` | — | Опциональный точный хост (НЕ добавлять `.run.app` целиком!) |
| `google.com` / `www.google.com` / `accounts.google.com` | Есть (`.google.com`) | Прямые Google IP (`6:Y`, `H:Y`) | Прямые Google IP (`6:-`, `H:Y`) | — | Провайдеры пропускают напрямую без перегрузки прокси, но NRPT остаётся прозрачным |

---

## 3. Целевой набор доменов по профилям (предложение для 1.2.4)

### 3.1. Профиль «Браузер» (`googleTargets` в `profiles.json`)

**Текущий состав (5 суффиксов):**
```json
[
  ".google.com",
  ".googleapis.com",
  ".gstatic.com",
  ".googleusercontent.com",
  ".google"
]
```

**Рекомендуемый расширенный состав (13 суффиксов):**
```json
[
  ".google.com",
  ".googleapis.com",
  ".gstatic.com",
  ".googleusercontent.com",
  ".google",
  ".goog",
  ".google.dev",
  ".withgoogle.com",
  ".deepmind.com",
  ".ai.studio",
  ".ai.dev",
  ".gvt1.com",
  ".ggpht.com",
  ".recaptcha.net"
]
```
*(14 суффиксов; проверяются в Firefox `network.trr.excluded-domains` тем же списком без ведущей точки.)*

#### Что покрывает каждый суффикс:
1. **`.google.com`** — `gemini.google.com`, `aistudio.google.com`, `makersuite.google.com`, `bard.google.com`, `notebooklm.google.com`, `notebook.google.com`, `jules.google.com`, `labs.google.com`, `flow.google.com`, `opal.google.com`, `antigravity.google.com`, `accounts.google.com`, `clients6.google.com` (`geminiweb-pa`, `alkalicore-pa`, `alkalimakersuite-pa`, `webchannel-alkalimakersuite-pa`, `notebooklm-pa`, `aisandbox-pa`, `signaler-pa`, `waa-pa`), `cloud.google.com`, `play.google.com`, `mail.google.com`, `drive.google.com`, `docs.google.com`, `usercontent.google.com`.
2. **`.googleapis.com`** — `generativelanguage.googleapis.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `antigravity-pa.googleapis.com`, `antigravity.googleapis.com`, `cloudaicompanion.googleapis.com`, `aiplatform.googleapis.com`, `aida.googleapis.com`, `aicode.googleapis.com`, `geller-pa.googleapis.com`, `proactivebackend-pa.googleapis.com`, `robinfrontend-pa.googleapis.com`, `notebooklm-pa.googleapis.com`, `labstailwind-pa.googleapis.com`, `aisandbox-pa.googleapis.com`, `speechs3proto2-pa.googleapis.com`, `storage.googleapis.com`, `firebaseinstallations.googleapis.com`, `discoveryengine.googleapis.com`, `jetski-webchannel.googleapis.com`.
3. **`.gstatic.com`** — `gemini.gstatic.com`, `www.gstatic.com`, `fonts.gstatic.com`, `ssl.gstatic.com`, `encrypted-tbn0.gstatic.com`.
4. **`.googleusercontent.com`** — `lh3..lh6.googleusercontent.com` (аватары, сгенерированные изображения Gemini/AI Studio), `play-lh.googleusercontent.com`.
5. **`.google`** — `antigravity.google`, `gemini.google`, `deepmind.google`, `generativeai.google`, `notebooklm.google`, `notebook.google`, `jules.google`, `labs.google`, `flow.google`, `flow-content.google`, `flowmusic.google`, `opal.google`, `playground.google`, `ai.google`.
6. **`.goog`** — `antigravity-unleash.goog`, `antigravity.static.usercontent.goog`, `scf.usercontent.goog`, `safecontentframe.static.usercontent.goog`, `signaler-pa.apis-tpczero.goog`, `o.pki.goog`.
7. **`.google.dev`** — `ai.google.dev`, `developers.google.dev`.
8. **`.withgoogle.com`** — `stitch.withgoogle.com`, `aitestkitchen.withgoogle.com`, `opal.withgoogle.com`, `experiments.withgoogle.com`.
9. **`.deepmind.com`** — `deepmind.com`, `www.deepmind.com`.
10. **`.ai.studio`** — `ai.studio` (официальный короткий домен Google AI Studio).
11. **`.ai.dev`** — `ai.dev` (официальный короткий домен Google AI Dev).
12. **`.gvt1.com`** — Google CDN загрузок компонентов, моделей, установщиков Chrome/Antigravity/Android (`redirector.gvt1.com`, `edgedl.me.gvt1.com`).
13. **`.ggpht.com`** — медиа-ассеты и аватары Google (`yt3.ggpht.com`, `lh3.ggpht.com`).
14. **`.recaptcha.net`** — Google reCAPTCHA (антибот-проверки на сервисах Google и партнёров).

---

### 3.2. Профиль `Core` (`targets` — Antigravity / IDE / CLI)

**Текущий состав (2 точных хоста):**
```json
[
  "daily-cloudcode-pa.googleapis.com",
  "generativelanguage.googleapis.com"
]
```

**Рекомендуемое расширение `targets` (в пределах лимита `Catalog.cs` ≤ 8 точных хостов!):**
```json
[
  "daily-cloudcode-pa.googleapis.com",
  "cloudcode-pa.googleapis.com",
  "generativelanguage.googleapis.com",
  "antigravity-pa.googleapis.com",
  "antigravity.googleapis.com",
  "antigravity-unleash.goog",
  "antigravity.google"
]
```
*(Итого 7 хостов ≤ 8; сохраняется совместимость `JC-1` и обеспечивается работа Antigravity Desktop / IDE / CLI даже при **выключенном** профиле «Браузер»!)*

> [!WARNING]
> **Проверка совместимости `Program.cs` / `Engine.ps1` / `JC-1`:** перед расширением `targets` проверить тесты `Journal.Compat.Tests.ps1`, `OfflineTests.UiV3.cs` и `OfflineTests.Contracts.cs` — ряд тестов ожидают конкретное число/имена `BuiltIn.Targets` и пробуют **каждый** хост из `targets` через DoH+TLS при проверке провайдера (`--network` / `Benchmark`). Обязательно убедиться, что все добавленные в `targets` хосты отвечают валидным TLS на всех 7 основных провайдерах из `profiles.json` (или оставить в `targets` только проверенные `daily-cloudcode-pa.googleapis.com`, `cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`, `antigravity-pa.googleapis.com`, `antigravity-unleash.goog` после живой пробы по всем 7 Tier A/B провайдерам!).

---

### 3.3. Профиль `Gemini Desktop` (`geminiTargets`)

**Текущий состав:**
```json
[
  "gemini.google.com",
  "geminiweb-pa.clients6.google.com"
]
```
**Дополнительные кандидаты (опционально для `geminiTargets`, если используется без «Браузера»):**
- `gemini.gstatic.com`
- `aistudio.google.com`
- `alkalimakersuite-pa.clients6.google.com`
- `proactivebackend-pa.googleapis.com`

---

## 4. Что СОЗНАТЕЛЬНО НЕ включать в `googleTargets` (и почему)

| Зона / Домен | Почему НЕ включать в дефолтный `googleTargets` |
| --- | --- |
| `.youtube.com`, `.googlevideo.com`, `.ytimg.com`, `.youtu.be` | Видеопотоки YouTube не проксируются Smart DNS (у провайдеров стоят лимиты полосы и отдельные анти-YouTube фильтры; маршрутизация `googlevideo.com` через SNI-прокси либо бессмысленна, либо ломает локальные GGC-кеши и конфликтует с Zapret). |
| `.run.app`, `.web.app`, `.firebaseapp.com`, `.appspot.com`, `.cloudfunctions.net` | Мультитенантные публичные облачные домены Google Cloud/Firebase — на них хостятся тысячи сторонних сайтов (включая чужие сервисы и фишинг). Если нужен автообновитель Antigravity (`antigravity-auto-updater-974169037036.us-central1.run.app`), добавлять только **точный FQDN**, никогда не `.run.app`. |
| `.google.ru`, `.google.co.uk` и 180+ ccTLD из `v2fly/google` | Создают ~180 лишних NRPT-правил в Windows (замедляют `Get-DnsClientNrptRule`, перегружают реестр `DnsPolicyConfig` и не используются ни в Gemini, ни в AI Studio, ни в Antigravity). |
| `.1e100.net`, `.g.co`, `.goo.gl` | Служебные PTR-имена и сокращатели ссылок; не несут критичных API-вызовов AI/Gemini (при необходимости `.g.co` безвреден, но избыточен). |
| `.android.com`, `.chrome.com`, `.blogger.com`, `.blogspot.com` | Не относятся к задачам AGDNS; лишняя поверхность перенаправления DNS. |
