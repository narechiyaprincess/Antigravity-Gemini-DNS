# Руководство по подписи, целостности и доверию релизов AGDNS

Документ описывает модель доверия, подтверждение авторства в Git, проверку целостности релизных артефактов и статус цифровой подписи Windows Authenticode для **AGDNS**.

---

## 1. Уровни доверия (что именно доказывает каждый механизм)

Разные механизмы решают разные задачи — ни один из них не подменяет остальные:

| Уровень | Механизм | Что подтверждает | Чего НЕ подтверждает | Статус в `1.2.4.2` |
|---|---|---|---|---|
| **1. Целостность файла** | `SHA256SUMS.txt` (SHA-256) | Бинарная целостность скачанного архива относительно опубликованной контрольной суммы (защита от обрыва загрузки и случайных искажений). | **Не подтверждает авторство**, если злоумышленник скомпрометировал сам хост и подменил одновременно и архив, и `SHA256SUMS.txt`. | **Активно** (2-строчный канонический `SHA256SUMS.txt` + автопроверка в `UpdateChecker`). |
| **2. Авторство исходного кода** | Подписанные коммиты и аннотированные теги Git (SSH / GPG, статус `Verified` на GitHub) | Что конкретный коммит и тег `v1.2.2` созданы владельцем ключа подписи. | Само по себе не доказывает, что загруженный бинарник собран именно из этого тега без модификаций. | **Готово к включению владельцем** (рекомендуется SSH signing, §2). |
| **3. Происхождение сборки (Provenance)** | GitHub Artifact Attestations (`actions/attest-build-provenance`, SLSA / Sigstore OIDC) | Криптографически связывает релизные ZIP и `SHA256SUMS.txt` с точным коммитом, тегом и workflow `.github/workflows/build.yml` на GitHub Actions. | Не снимает предупреждение Windows SmartScreen при первом запуске EXE. | **Подготовлено в `.github/workflows/build.yml`** (активируется автоматически при пуше тега `v*` на GitHub). |
| **4. Воспроизводимость** | Детерминированная сборка (`Deterministic=true`, `PathMap`, `global.json`) | Любой пользователь может собрать EXE из `AGDNS-1.2.2-src.zip` и получить побайтово идентичный SHA-256 EXE при той же полосе .NET SDK. | Не заменяет доверие Windows к издателю. | **Подтверждено** (2× чистая сборка: дерево исходников и распакованный `src.zip`). |
| **5. Издатель Windows** | Authenticode Code Signing (`signtool` + доверенный сертификат ЦС) | Подтверждает личность издателя на уровне ОС Windows и репутацию SmartScreen. | — | **Отсутствует (`NotSigned`)** — явно задокументированное ограничение (§5). |

---

## 2. Идентичность Git и подпись коммитов/тегов (`Verified` на GitHub)

### 2.1. Почему рекомендуется SSH Signing (а не GPG)

На Windows 10/11 встроен клиент **OpenSSH** (`ssh-keygen.exe`) и современный **Git** (`>= 2.34`; в текущем окружении проверено `git 2.55.0` и `OpenSSH_for_Windows_9.5p2`).  
Сравнение вариантов:

- **SSH Signing (`gpg.format = ssh`) — рекомендованный вариант:**
  - Не требует установки GnuPG / Kleopatra / gpg-agent.
  - Использует компактный ключ `ed25519`.
  - Нативно поддерживается GitHub (значок **Verified** для коммитов и аннотированных тегов `git tag -s`).
  - Легко проверяется локально через `allowed_signers`.
- **GPG Signing (`gpg.format = openpgp`):**
  - Требует отдельной установки GnuPG и управления сроком действия / отзыва PGP-ключа.
  - Имеет смысл только если дополнительно нужны отсоединённые PGP-подписи `.asc` для файлов вне GitHub.

> [!IMPORTANT]
> **Историю Git переписывать запрещено.** Подписи применяются только к новым коммитам и релизным тегам (начиная с `v1.2.2`). Не создавайте и не храните приватные ключи внутри репозитория.

### 2.2. Настройка авторства и SSH-подписи (выполняет владелец)

1. Проверьте имя автора и email в Git (для приватности можно использовать GitHub noreply email):
   ```powershell
   git config --global user.name "narechiyaprincess"
   git config --global user.email "<ваш-email-привязанный-к-GitHub>"
   ```
2. Создайте отдельный ключ Ed25519 для подписи коммитов и тегов (с парольной фразой):
   ```powershell
   ssh-keygen -t ed25519 -C "agdns-git-signing" -f "$env:USERPROFILE\.ssh\agdns_signing_ed25519"
   ```
3. Добавьте содержимое публичного ключа (`$env:USERPROFILE\.ssh\agdns_signing_ed25519.pub`) в настройках GitHub:  
   **Settings → SSH and GPG keys → New SSH key → Key type: `Signing Key`** (обязательно выбрать тип *Signing Key*, а не *Authentication Key*).
4. Включите подпись коммитов и тегов в Git:
   ```powershell
   git config --global gpg.format ssh
   git config --global user.signingkey "$env:USERPROFILE\.ssh\agdns_signing_ed25519.pub"
   git config --global commit.gpgsign true
   git config --global tag.gpgsign true
   ```
5. Для локальной проверки подписей (`git verify-commit` / `git verify-tag`) создайте файл разрешённых подписантов:
   ```powershell
   $pub = (Get-Content "$env:USERPROFILE\.ssh\agdns_signing_ed25519.pub" -Raw).Trim()
   $email = (git config user.email).Trim()
   Set-Content -Path "$env:USERPROFILE\.ssh\allowed_signers" -Value "$email namespaces=`"git`" $pub" -Encoding ascii
   git config --global gpg.ssh.allowedSignersFile "$env:USERPROFILE\.ssh\allowed_signers"
   ```
6. Создание и проверка подписанного релизного тега (только после явного решения о публикации):
   ```powershell
   git tag -s v1.2.2 -m "AGDNS 1.2.2"
   git verify-tag v1.2.2
   ```

---

## 3. Воспроизводимая генерация и проверка контрольных сумм (`SHA256SUMS.txt`)

### 3.1. Процедура упаковки релиза

```powershell
# 1. Чистая детерминированная сборка Release EXE
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\app\Build.ps1 -OutputDirectory .\dist\build

# 2. Чистый архив исходников (без .work, donors, _local, бинарников и секретов)
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\package-source.ps1 -OutputPath .\dist\AGDNS-1.2.4.2-src.zip

# 3. Портативный ZIP (EXE + README.md + MIT LICENSE + 5 notice-файлов: AGDNS-SANS-OFL.txt и 4 .NET notices) и канонический 2-строчный SHA256SUMS.txt
powershell -NoProfile -ExecutionPolicy Bypass -File .\src\app\Package.ps1 `
  -ExePath .\dist\build\AGDNS.exe `
  -OutputDirectory .\dist `
  -ReadmePath .\README.md `
  -SourceZipPath .\dist\AGDNS-1.2.4.2-src.zip
```

`Package.ps1` дополнительно перепроверяет `--version` EXE против `<Version>` в `src/app/AGDNS.csproj` и независимо сверяет SHA-256 бинарника внутри созданного ZIP-архива.

### 3.2. Проверка файлов пользователем (Windows PowerShell)

Скачайте `AGDNS-1.2.2-win-x64.zip` (и при необходимости `AGDNS-1.2.2-src.zip`) и `SHA256SUMS.txt` в одну папку, затем выполните:

```powershell
Get-Content .\SHA256SUMS.txt | Where-Object { $_.Trim() } | ForEach-Object {
  $parts = $_ -split '\s+', 2
  $expected = $parts[0].ToUpperInvariant()
  $file = $parts[1].Trim()
  if (Test-Path -LiteralPath $file) {
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -eq $expected) { Write-Host "OK   $file ($actual)" -ForegroundColor Green }
    else { Write-Error "MISMATCH $file (expected=$expected actual=$actual)" }
  }
}
```

### 3.3. Проверка GitHub Artifact Attestations (SLSA Build Provenance)

В `.github/workflows/build.yml` для релизных тегов `v*` подключён официальный шаг `actions/attest-build-provenance` (закреплён по полному commit SHA, права `id-token: write` и `attestations: write` выданы строго изолированной tag-only задаче `release`, без расширения прав на PR/ветки).

После публикации тегового релиза через GitHub Actions любой пользователь с установленным [GitHub CLI (`gh`)](https://cli.github.com/) может проверить криптографическое происхождение артефакта:

```powershell
gh attestation verify .\AGDNS-1.2.2-win-x64.zip --owner narechiyaprincess
gh attestation verify .\SHA256SUMS.txt --owner narechiyaprincess
```

---

## 4. Метаданные PE исполняемого файла (`AGDNS.exe`)

В `src/app/AGDNS.csproj` для версии `1.2.2` закреплены согласованные метаданные версии и авторства:

| Поле PE VersionInfo | Значение в `1.2.2` |
|---|---|
| `ProductName` | `AGDNS` |
| `FileDescription` | `AGDNS` |
| `ProductVersion` | `1.2.2` (`IncludeSourceRevisionInInformationalVersion=false` для побайтовой воспроизводимости) |
| `FileVersion` | `1.2.2.0` |
| `CompanyName` | `narechiyaprincess` |
| `LegalCopyright` | `Copyright (c) 2026 narechiyaprincess (MIT License)` |
| `OriginalFilename` / `InternalName` | `AGDNS.dll` *(стандартное поведение .NET self-contained single-file apphost, копирующего ресурсы версии из корневой управляемой сборки)* |
| Application Icon | Встроенная многоразмерная иконка `src/app/app.ico` (16–256 px) |

Команда быстрой проверки метаданных и подписи EXE:

```powershell
[Diagnostics.FileVersionInfo]::GetVersionInfo((Resolve-Path .\AGDNS.exe).Path) |
  Select-Object ProductName, FileDescription, ProductVersion, FileVersion, CompanyName, LegalCopyright, OriginalFilename
Get-AuthenticodeSignature .\AGDNS.exe | Select-Object Status, StatusMessage
```

---

## 5. Цифровая подпись Windows Authenticode (анализ и перспектива)

### Текущий статус в `1.2.2`

Исполняемый файл `AGDNS.exe` в релизе `1.2.2` **не имеет подписи Authenticode (`Status: NotSigned`)**.  
При первом запуске на новой системе Windows SmartScreen может показать предупреждение о неизвестном издателе — это ожидаемое поведение неподписанного open-source бинарника, а не ошибка сборки.

> [!WARNING]
> **Запрещено использовать self-signed сертификат** для публикации публичных релизов и выдавать его за доверенную подпись издателя. Self-signed подпись не признаётся Windows/SmartScreen, создаёт ложное ощущение безопасности и ухудшает диагностику подлинности.

### Сравнение доступных вариантов Authenticode

| Вариант | Стоимость | Подтверждает издателя Windows | SmartScreen | Ограничения и требования |
|---|---|---|---|---|
| **Self-signed сертификат** | Бесплатно | **Нет** (недоверенный корень) | Не улучшает (остаётся «Неизвестный издатель») | Неприемлем для публичного распространения. |
| **SignPath Foundation** *(OSS)* | Бесплатно для одобренных OSS-проектов | **Да** (доверенный ЦС) | Постепенный набор репутации | Требует заявки, одобрения проекта, строгой политики некоммерческого OSS и сборки строго в доверенном CI. |
| **Microsoft Azure Artifact Signing (Trusted Signing)** | Платно (~$9.99/мес. базовый план) | **Да** (корень Microsoft) | Высокое доверие сразу | Требует верификации личности/организации; доступность зависит от юрисдикции и типа аккаунта. |
| **Коммерческий OV Code Signing** *(Sectigo / DigiCert / SSL.com и др.)* | Платно (годовая подписка) | **Да** | Требует накопления репутации по загрузкам | С июня 2023 года по правилам CA/B Forum ключ обязан храниться на аппаратном токене (FIPS 140-2 Level 2+) или в облачном HSM. |
| **Коммерческий EV Code Signing** | Платно (выше OV) | **Да** | Немедленная репутация SmartScreen | Требует регистрации юрлица/расширенной проверки и аппаратного HSM/облачного KMS. |

### Интеграция Authenticode в pipeline в будущем (без секретов в репозитории)

Когда владелец получит доверенный сертификат (например, SignPath, Azure Artifact Signing или облачный HSM):
1. Подпись добавляется отдельным шагом в `.github/workflows/build.yml` **строго перед упаковкой ZIP и генерацией `SHA256SUMS.txt`** (чтобы `SHA256SUMS.txt` и проверка внутри `Package.ps1` покрывали уже подписанный EXE).
2. Учётные данные / OIDC-токены хранятся исключительно в защищённых **GitHub Actions Environments / Secrets** с ручным одобрением на релизном теге.
3. Использование RFC 3161 timestamp server (например, `http://timestamp.digicert.com`) гарантирует валидность подписи даже после истечения срока действия сертификата.

---

## 6. Правила защиты секретов

- В репозитории и в `AGDNS-1.2.2-src.zip` запрещено хранить `.pfx`, `.p12`, `.key`, `.pem`, `.env*`, токены GitHub, локальные пути пользователей и приватные конфиги.
- Скрипт `src/tools/package-source.ps1` автоматически блокирует упаковку при обнаружении секретосодержащих расширений или бинарных файлов.
- Автоматическое обновление (`UpdateChecker.cs`) сохраняет строгий fail-closed контур: HTTPS allowlist (`api.github.com`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `github-releases.githubusercontent.com`), резервный `github.com` web fallback при `403`/`429`/`5xx`, проверку отзыва TLS-сертификатов (`CertRevocation.Callback`), SHA-256 (`SHA256SUMS.txt` + API `digest`), PE32+ x64, `--version`, защиту от reparse points и защиту от downgrade (кроме явного возврата Бета → Релиз).

---

## 7. Zero-commit публикация обновлений (`stable` и `beta`)

Для локальной публикации сборок без ручной загрузки архивов в браузере и без коммитов сырого кода в основную ветку используется `src/tools/publish-update.ps1`:

- **Бета-канал (по умолчанию — `MainRepoPrerelease`, GitHub Pre-Release в `narechiyaprincess/Antigravity-Gemini-DNS`, без создания нового репозитория):**
  1. Соберите, проверьте и посмотрите план в безопасном офлайн-режиме (`-DryRun`, без сетевых запросов и без правки `AGDNS.csproj`):
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\publish-update.ps1 -Channel beta -Build -Version 1.2.4.3-beta.1 -Notes "Срочный фикс" -DryRun
     ```
  2. Для фактической публикации (через `gh auth login` или переменную окружения `GITHUB_TOKEN`, без локальных `git commit` / `git push`):
     ```powershell
     powershell -NoProfile -ExecutionPolicy Bypass -File .\src\tools\publish-update.ps1 -Channel beta -Build -Version 1.2.4.3-beta.1 -Notes "Срочный фикс"
     ```
- **Альтернативные бэкенды (`-BetaBackend`):**
  - `MainRepoPrerelease` *(по умолчанию)* — GitHub Pre-Release в основном репозитории `narechiyaprincess/Antigravity-Gemini-DNS` (`UpdateChannelFeed.CreateMainRepoPrereleaseFeed`).
  - `GitHubBetaRepo` — отдельный binary-only репозиторий `narechiyaprincess/AGDNS-beta` (проверяется параллельно; `404` игнорируется и кэшируется на 1 час в памяти).
  - `CustomManifest` — генерация `beta-manifest.json` + ZIP + `SHA256SUMS.txt` для собственного HTTPS-хостинга / Cloudflare R2 / S3 (`UpdateChannelFeed.CreateStaticManifestFeed`).
- Подробное руководство по автообновлениям, нумерации SemVer, возврату на стабильную и выпуску бета-хотфиксов см. в [`docs/BETA_AND_UPDATES_GUIDE.md`](BETA_AND_UPDATES_GUIDE.md).
- **Стабильный канал (`-Channel stable`):** по умолчанию создаёт Draft-релиз с `AGDNS-<ver>-win-x64.zip`, `AGDNS-<ver>-src.zip` и 2-строчным `SHA256SUMS.txt` (опционально можно передать `-SigningKeyPath` на внешний ECDSA P-256 ключ вне репозитория для генерации подписанного `update-descriptor.json`).
