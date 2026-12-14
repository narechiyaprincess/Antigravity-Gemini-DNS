# AGDNS v1.2.4 — Release Notes (GitHub Release Draft)

> **Обложка релиза:** загрузить [`assets/brand/release-cover-1.2.4.png`](../../assets/brand/release-cover-1.2.4.png) (`1920×880`) в начало описания GitHub Release (или сослаться напрямую на raw-файл из ветки `main`).

---

```markdown
<img width="1920" height="880" alt="AGDNS 1.2.4 — Browser DNS & Reversible Inject" src="https://raw.githubusercontent.com/narechiyaprincess/Antigravity-Gemini-DNS/main/assets/brand/release-cover-1.2.4.png" />

> Обновления на GitHub выходят с небольшой задержкой — свежие сборки, новости и оперативные фиксы всегда сначала в Telegram: https://t.me/sexelysium

### Что нового в AGDNS 1.2.4

#### Обратимый Browser Inject и диагностика 16 браузеров

- **Диагностика 16 браузеров Windows:** Google Chrome, Microsoft Edge, Mozilla Firefox (Stable, Developer Edition, Nightly, ESR — с точным вычислением `CityHash64` для нескольких установок Firefox на одном ПК), Opera, Opera GX, Opera Air, Brave, Яндекс Браузер, Vivaldi, Waterfox, Zen, LibreWolf, Floorp, Thorium, Chromium, Arc.
- **Автонастройка браузера в один клик (без MITM и без Root CA):**
  - **Chromium-браузеры:** динамические политики `HKLM` (`DnsOverHttpsMode = "off"`, `BuiltInDnsClientEnabled = 0`, опционально QUIC/ECH compat) — применяются без перезапуска браузера; при откате удаляются все созданные AGDNS значения и пустые родительские ключи (баннер «Управляется организацией» исчезает).
  - **Firefox и Gecko-форки (Smart Split Mode):** исключает в `network.trr.excluded-domains` только 14 доменов Google/AI — пользовательский DoH для остальных сайтов сохраняется; при откате восстанавливается исходный список пользователя.
  - **Opera / Opera GX / Opera Air:** безопасный атомарный патч `Local State` только при закрытом процессе конкретного экземпляра, с проверкой reparse-точек, SHA-256 бэкапом и drift-safe откатом.
- **Защита от чужих политик и встроенных VPN (`BO-01`–`BO-06`):** при наличии корпоративной GPO AGDNS не перезаписывает её (`BROWSER_POLICY_FOREIGN_CONFLICT`); встроенные VPN браузеров (`Edge Secure Network`, `Opera VPN`, `Brave VPN`, `Yandex Protect / DNSCrypt`) точно определяются в Doctor и оверлее «Браузер».
- **Полная симметрия отката:** все применённые AGDNS политики автоматически снимаются при нажатии **«Отключить мост»** (`--restore`) или через **«Откатить политику»** (`--browser-inject-rollback`).

#### Расширенный каталог Google / AI (14 суффиксных зон)

- Область **«Браузер»** (`--browser`) расширена с 5 до **14 NRPT-суффиксов** (`profiles.json` v`2026.12.14.1`): `.google.com`, `.googleapis.com`, `.gstatic.com`, `.googleusercontent.com`, `.google`, `.goog`, `.google.dev`, `.withgoogle.com`, `.deepmind.com`, `.ai.studio`, `.ai.dev`, `.gvt1.com`, `.ggpht.com`, `.recaptcha.net`.
- Покрывает **Gemini**, **Google AI Studio**, **Antigravity Web**, **NotebookLM**, **DeepMind**, **Stitch**, **Jules**, **Google Labs** и сервисы Google в браузере.
- **Честная галочка на плитке «Браузер»:** зелёный статус `Verified` ✓ загорается только когда мост подтверждён и в выбранном браузере нет активного обхода через Secure DNS.

#### Типографика `AGDNS Sans`, UX и надёжность

- **Встроенный шрифт `AGDNS Sans`** (SIL Open Font License 1.1, собирается воспроизводимо из Google Sans; лицензия `docs/licenses/AGDNS-SANS-OFL.txt` включена в пакет).
- Полная полировка вёрстки на **96–192 DPI (RU и EN)**, улучшенные переходы состояния моста, самоисцеления и пояснения при антибот-редиректе Google `/sorry` / `HTTP 429` и активном VPN.
- **Верификация релиза:** `29/29` ворот `STANDARD` PASS (`SELF_TEST 4383/4383`, `ALL_CONTRACTS 899/899`, `ENGINE_PS 783/783` вкл. `JC-1`, `E2E_OFFLINE 437/437`, `UI_SCALE 96–192 DPI RU/EN 10/10`, `--ui-stress` PASS), воспроизводимая сборка из `AGDNS-1.2.4-src.zip` подтверждена побайтово.

[CHANGELOG.md — полная история изменений](https://github.com/narechiyaprincess/Antigravity-Gemini-DNS/blob/main/CHANGELOG.md)

### Скачать

- **`AGDNS-1.2.4-win-x64.exe`** — портативный запуск в один клик (всё включено, .NET 10 внутри).
- **`AGDNS-1.2.4-win-x64.zip`** — портативный архив с EXE, `README.md` и лицензиями (также используется встроенным автообновлением на вкладке **«Инфо»**).
- **`AGDNS-1.2.4-src.zip`** — воспроизводимые исходники.
- **`SHA256SUMS.txt`** — контрольные суммы всех файлов релиза.

#### Контрольные суммы (SHA-256)

```text
29E553265A686761F07EC0E5948CEAB3099DF39C1D99EF796E8C6C2D8C724B22  AGDNS-1.2.4-win-x64.exe
DC9D4637ACA811577F31A5BF0DA3DC378C5DAA89ED90DF31F2BE61D992429D7A  AGDNS-1.2.4-win-x64.zip
5B74EADC2EE4D0E0D7FE673F37906BCE42744873687AFC991D1D01AE9535A123  AGDNS-1.2.4-src.zip
```
```
