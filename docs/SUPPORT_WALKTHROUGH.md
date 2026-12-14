# Буклет поддержки: диагноз за пять минут / Support walkthrough: five-minute diagnosis

Команды сверены с `--help` и диспетчером CLI текущего дерева (`AGDNS.exe --help`, RU/EN; assisted-команды — реестр в `Program.cs`). Команды с UAC помечены **[UAC]** —
это owner-only гейт: без явного поручения владельца и стенда их не запускают.
All commands verified against the current `--help`. UAC commands are marked **[UAC]** — owner-only gate:
never run them without the owner's explicit instruction and the registered test stand.

## 1. Что сломалось: Direct, DoH или ALT / What is broken: Direct, DoH or ALT

```powershell
AGDNS.exe --status        # JSON: Phase/State + аддитивный Snapshot со слоями (TransportVerified из --status никогда не заявляется)
AGDNS.exe --doctor        # слои Doctor: сеть / журнал / правила / конфликты / порт 53 / провайдер / ответы / TLS / VPN / браузер
AGDNS.exe --diagnose      # развёрнутая диагностика движка (только чтение)
AGDNS.exe --network       # проба провайдера без записи (--plain — обычный DNS-путь)
```

- **Direct** — провайдер отвечает без моста. Проверка: `--assisted-direct` (только наблюдение, без записи до подтверждения).
- **DoH (managed)** — мост применил NRPT+DoH профиля. `AGDNS.exe --assisted-native` показывает план; применение — через trust-диалог GUI или обычный `--enable` **[UAC]**.
- **ALT (hosts)** — запасной режим: блок `# AGDNS_ALT_HOSTS_BEGIN..END` в hosts. Признак в статусе/Doctor — `ALT_HOSTS_ACTIVE`; срок блока 7 суток, старше — состояние Stale (не «активен»).
- Транспорт «сверен» только когда слой Snapshot говорит `Verified`; DNS-ответ сам по себе этого не доказывает.

## 2. Найти правильную копию клиента / Find the right client copy

```powershell
AGDNS.exe --patcher-scan antigravity   # инвентарь по установкам (InstallId), только чтение
AGDNS.exe --patcher-scan ide
AGDNS.exe --patcher-scan cli
AGDNS.exe --patcher-dry-run cli --rule <id>   # план без записи: хеш цели, правило, правило применимости
```

Сверяйте `InstallId` и путь из скана: патчер работает только с конкретной найденной копией.
Чужой/подменённый файл план отклонит; план после обновления клиента нужно повторить (новый скан).

## 3. Подтвердить причину stale / Confirm why something is stale

- Откройте Doctor (`--doctor`): слой, который `Fail`, называет причину; `Skipped` — «не измерено», а не «исправно».
- Свежесть доказательств: evidence revision меняется при смене сети; старый замер не показывается как текущий.
- ALT-блок старше 7 суток — Stale: повторите проверку или переподключите штатным путём, не правьте hosts вручную.

## 4. Восстановление / Restore

```powershell
AGDNS.exe --restore                # [UAC] штатный откат моста по журналу
AGDNS.exe --rollback-conflicts     # [UAC] откатить правки конфликтов из backup
AGDNS.exe --patcher-restore cli    # [UAC при нужде] восстановить оригинал из vault (проверяется побайтово)
AGDNS.exe --recovery-instructions -   # [UAC не нужен] шаги ручного восстановления из текущего журнала (сухой вывод)
```

Обновление не применилось/не запустилось: квитанция `AGDNS-update-<op>.json` рядом с целью обновления;
восстановление — `AGDNS.exe --update-recover <receipt.json>` (без сети; чужой подменённый файл не трогает).

## 5. Снять доказательства без секретов / Capture redacted evidence

- GUI: вкладка «Логи» → «Отчёт для поддержки» (предпросмотр с редакцией перед сохранением).
- CLI: `AGDNS.exe --export-report` — тот же очищенный текст.
- Редакция убирает: имя пользователя, имя компьютера, пути профилей и Desktop, токены/ключи/пароли (включая `*_TOKEN=…` env-присвоения и auth в URL), SSID. Хосты провайдеров остаются — по ним видна причина.
- Никогда не прикладывайте неприкрытый `settings.json` или логи целиком.

## 6. Проверить SHA / Verify SHA-256

```powershell
Get-FileHash .\AGDNS.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt   # строки вида "<hash>  AGDNS-<версия>-win-x64.zip"
```

Хэш должен совпасть с `SHA256SUMS.txt` рядом с архивом; ZIP также валидируется по составу
(`src/tools/Validate-Package.ps1 -ZipPath …` — только AGDNS.exe, LICENSE и четыре notice-файла).

## Owner-only гейты, которые поддержка не обходит

- `--enable`, `--restore`, `--resolve-conflicts`, `--patcher-apply/restore` — нужен явный UAC и стенд (A01/K02).
- Установка обновления и production trust — только после K03; ручной bootstrap из 1.2.2 описан в
  `docs/v1.3.0/UPDATE_AND_RELEASE_CHANNELS.md` (раздел про legacy bootstrap).
- Подтверждения из GUI (trust/consent) нельзя заменять флагами в обход диалога.

Связанные доказательства кампании лежат в run-dir `.work/opencode-130/run-20261211-001/receipts/`
(O2-06 вертикаль, O3-04 транзакция патчера, O5-04/O5-05 обновление и recovery, O6-02 валидатор пакета).
