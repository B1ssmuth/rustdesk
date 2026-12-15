# YES Desk 4.5.8 Final Rework

Кандидат в ветке `fix/yesdesk-4.5.8-final-rework` основан на `b27ffb6f59329e5fff3c0efc7bdc4a4d0616f63f`. Для этого кандидата используйте данную инструкцию. Документ [предыдущего кандидата](YESDESK-4.5.8-RC.md) описывает откатный образ и прежний процесс GPSI.

## Локальная сборка владельцем

На Windows x64 установите инструменты по [инструкции локальной сборки](YESDESK-WINDOWS-LOCAL-BUILD.md). Перейдите к итоговому коммиту кандидата. При наличии корпоративного файла настроек передайте его исходным путём.

```powershell
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Diagnostic -Ref HEAD
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Build -BridgeMode Native -Ref HEAD -EnterpriseConfig '<абсолютный_путь_к_конфигурации_Client>'
pwsh -NoProfile -File .\enterprise\agent\Build-Agent.ps1
```

Первая команда выполняет диагностику. Вторая создаёт Client MSI и portable Client. Третья создаёт Agent MSI по текущему checkout. Фактические пути выводятся скриптами, хеши находятся рядом с результатами. Для воспроизведения терминала достаточно Client. Helper создаётся первым, его точный SHA-256 встраивается в библиотеку Client. Если политика подписи требует подписать helper, подпишите его **до** вычисления хеша и сборки библиотеки и упакуйте те же байты. Подпись внешних MSI и portable EXE после упаковки выполняется штатно.

### Как читать диагностику терминала

Старый процесс был повторным запуском Client. Windows могла завершить его ещё до Rust и до подключения именованных каналов, поэтому отсутствие строк helper в логах совместимо с ошибкой загрузчика. Новый нативный exe не загружает Flutter и библиотеку Client. Сервис проверяет хеш helper, создаёт его с персональным токеном оператора, проверяет сеанс и PID на обоих каналах, затем получает маркеры входа, рабочего стола и ConPTY. Проверка оконной станции загружает USER32 из System32 после маркера входа, чтобы сбой на этом этапе был различим в логе. Код Windows пишется сервисом даже при завершении до входа в helper. Код `0xC0000142` сам по себе не идентифицирует DLL или защитный продукт.

После установки Client MSI на пилотной станции выполните однострочные команды в повышенном PowerShell. Команды читают состояние. Имена служб и значение `InstallLocation` берутся из установленного Client.

```powershell
Get-CimInstance Win32_Service | Where-Object Name -eq 'YES Desk' | Select-Object Name,State,StartName,PathName
Get-Item (Join-Path (Get-ItemPropertyValue 'HKLM:\SOFTWARE\YES Apart\YES Desk\Installer' 'InstallLocation') 'YesDeskTerminalHelper.exe') | Select-Object FullName,Length,LastWriteTime
Get-FileHash (Join-Path (Get-ItemPropertyValue 'HKLM:\SOFTWARE\YES Apart\YES Desk\Installer' 'InstallLocation') 'YesDeskTerminalHelper.exe') -Algorithm SHA256
quser
Get-ChildItem "$env:ProgramData","$env:windir\System32\config\systemprofile\AppData\Roaming","$env:APPDATA" -Directory -ErrorAction SilentlyContinue | Where-Object Name -Match 'YES.?Desk|RustDesk' | ForEach-Object { Get-ChildItem $_.FullName -Filter '*.log' -File -Recurse -ErrorAction SilentlyContinue } | Select-String 'stage=(helper_|pipe_|conpty|shell_)' | Select-Object -Last 60
Get-WinEvent -FilterHashtable @{LogName='Application';StartTime=(Get-Date).AddMinutes(-15);Id=1000,1001} -ErrorAction SilentlyContinue | Where-Object Message -Match 'YesDeskTerminalHelper|YES_Desk|cmd.exe|powershell.exe' | Select-Object TimeCreated,Id,Message
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';StartTime=(Get-Date).AddMinutes(-15)} -ErrorAction SilentlyContinue | Where-Object Message -Match 'YesDeskTerminalHelper|YES_Desk|cmd.exe|powershell.exe' | Select-Object TimeCreated,Id,Message
```

Если ошибка остаётся, зафиксируйте UTC, SHA клиента и helper, тип сеанса, последний маркер и hex-код. Если есть `helper_created_suspended`, но нет подключения к IPC, соберите локальную трассировку загрузки образов для PID helper штатным способом вашей организации. Состояние до `conpty` отделяет загрузчик/контекст helper от запуска оболочки. Для постоянного отказа после `RDY1` ищите `helper_finished` и сопоставляйте с PID и временем. Обезличьте вывод перед передачей.

## Обновление Management на Ubuntu

Соберите образ из корня указанного checkout на машине владельца, доставьте его установленным способом. Используйте отдельный тег, поскольку предыдущий образ тоже имеет версию 4.5.8.

```bash
docker build --platform linux/amd64 -t yesdesk-management:4.5.8-final-rework enterprise/management
docker image inspect yesdesk-management:4.5.8-final-rework --format '{{.Id}} {{.Architecture}}'
```

Используйте фактический проект Compose, все действующие файлы `-f` в прежнем порядке, env-файл и рабочий каталог. Текущий контейнер `yesdesk-management-api-458` сохраните как образ отката. До обслуживания сделайте снапшот и согласованный дамп PostgreSQL, копию тома ПО, всех Compose/env-файлов, настроек Nginx и AD Sync. Сохраните DB secret, MFA key, корпоративный ключ подписи, цепочки LDAPS, действующие principal/keytab и зарегистрированные Docker-сети. Защитите копии правами владельца. Для внешней PostgreSQL используйте штатный бэкап с проверкой восстановления.

```bash
DC=(docker compose --project-name '<проект>' --project-directory '<каталог>' --env-file '<env-файл>' -f '<основной-файл>' -f '<действующий-override>')
umask 077
"${DC[@]}" config --quiet
"${DC[@]}" ps
OLD=$(docker inspect --format '{{.Image}}' yesdesk-management-api-458)
docker image tag "$OLD" yesdesk-management:4.5.8-before-final-rework
"${DC[@]}" exec -T db sh -c 'PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")" exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > yesdesk-before-final.dump
"${DC[@]}" exec -T db pg_restore -l < yesdesk-before-final.dump > yesdesk-before-final.contents
```

Выберите именно действующую точку монтирования внутри контейнера. В новом примере Compose это `/srv/software`. На Ubuntu сохраните `/srv/yesdesk/software`, включая существующую папку `private` и старые байты. Management от UID/GID 65532 должен иметь чтение и запись в `private`. Для HTTPS-развёртывания достаточно `YESDESK_SOFTWARE_STORAGE=<абсолютный_путь_в_контейнере>`. Миграция переносит проверенные MSI из прежнего каталога в список нового потока. Для них сохраняются ID и хеш, а исходные байты берутся из прежнего `private`. Для прежних неподписанных MSI и EXE загрузите исходный файл и пройдите новую проверку. Старый каталог, назначения и аудит остаются доступны из откатного образа. Переменная `YESDESK_SOFTWARE_DATA_HOST` используется только Compose как источник bind mount. `YESDESK_SOFTWARE_SIGNING_CA` необязательна. При отсутствии PEM используется системное доверие проверяющего инструмента. При недоверенной цепочке сначала добавьте утверждённые корневые/промежуточные сертификаты по правилам организации. Подпись с ошибкой целостности блокируется и не переводится в категорию неподписанных.

Для официального 7-Zip EXE применяется фиксированный параметр `/S`. Добавьте SHA-256 проверенного дистрибутива и архитектуру **полезной нагрузки** в JSON-объект, который читается через `YESDESK_SOFTWARE_EXE_RELEASES`. Используйте [необязательный override](../enterprise/compose.software-exe.yaml) с `YESDESK_SOFTWARE_EXE_RELEASES_HOST`. Ключ объекта — 64 строчных hex-символа реального SHA-256. Значение — `"x86"`, `"x64"` или `"arm64"`. x64-дистрибутив 7-Zip может использовать x86-обёртку. Сервер сверяет PE и извлекает версию, продукт и производителя из ресурсов файла. Другие EXE требуют собственной проверенной схемы и в этом кандидате не добавлены. При отсутствии manifest установка MSI доступна, загрузка EXE возвращает понятную причину.

Проверьте действующий лимит файла `512m` в location Nginx для API, а также таймауты запросов клиента и промежуточного прокси. Management передаёт тело файла потоком, а задание содержит метаданные и хеш. Скачивание агента привязано к аутентифицированному устройству и конкретному заданию.

Создайте отдельный override образа `yesdesk-final-image.yaml`. Для Compose без поддержки `!reset` воспроизведите исходную конфигурацию с заменой только соответствующих секций `build:` на `image:`.

```yaml
services:
  api:
    image: yesdesk-management:4.5.8-final-rework
    build: !reset null
    pull_policy: never
  migrate:
    image: yesdesk-management:4.5.8-final-rework
    build: !reset null
    pull_policy: never
```

Испытайте всё на копии базы. В согласованное окно остановите выдачу заданий и снимите согласованный бэкап. Запускайте мигратор с теми же сетью и секретом БД. Ему не нужна новая PostgreSQL.

```bash
RC=("${DC[@]}" -f '<абсолютный-путь>/yesdesk-final-image.yaml')
"${RC[@]}" config --quiet
"${DC[@]}" stop api
"${RC[@]}" run --rm --no-deps --pull never migrate
"${RC[@]}" up -d --no-deps --no-build --pull never api
curl --fail --silent --show-error '<внешняя-база-URL-Management>/health/live'
curl --fail --silent --show-error '<внешняя-база-URL-Management>/health/ready'
"${RC[@]}" logs --since 10m api
```

Если команда обновления зависит от отдельного systemd AD Sync, сохраните его файлы, расписание, LDAPS-настройки и сеть. После проверки совместимости поменяйте только образ в действующем конфиге AD Sync и проверьте свежесть его каталога. Убедитесь, что доменный и недоменный оператор проходят AD + MFA, существующее устройство зарегистрировано и может подключиться корпоративным способом. Обновите на пилоте Agent MSI и Client MSI поверх прежних. Для развёртывания ПО нужны новые Management, Client и Agent. Старый Agent продолжает штатные задания и инвентаризацию. Новый Agent объявляет развёртывание отдельным заголовком и продолжает обычные задания с предыдущим API. Старый интерфейс GPSI из предыдущего Client не поддерживается новым API.

### Откат

1. Приостановите выдачу заданий, отмените ещё не выданные задания установки. Проверьте незавершённые операции и дождитесь завершения активных установщиков на пилоте. После отката они могут продолжать работу локально.
2. Запустите предыдущий образ с сохранёнными исходными mounts/env/сетями через временный override только для `api`, указав сохранённый тег `yesdesk-management:4.5.8-before-final-rework`. Выполните `up -d --no-deps --no-build --pull never api` с этим стеком и проверьте внешний `/health/ready`.
3. Штатный откат образа оставляет 027, которая добавляет таблицу и два поля. Старый API игнорирует их. Новый каталог и история остаются в БД. При откате на старый UI потребуется прежний Client. Возврат старых бинарников выполняйте с проверкой сохранения регистрации, при необходимости удалив только пакет приложения и установив сохранённый пакет в соответствии с политикой владельца.
4. Восстановление дампа применяйте, если повреждены данные или согласован полный возврат состояния. Остановите потребителей БД, сначала испытайте восстановление в отдельную базу и восстановите согласованную копию файлов. Восстановление снимка удалит поздние изменения, включая аудит после снимка.

### Демонтаж прежнего Software Deployment

Выполняйте после успешного пилота и окончания окна отката. Владельцем остаётся администратор AD и Ubuntu.

1. В GPMC экспортируйте отчёт и сделайте резервную копию пилотной GPO. Найдите старые установочные назначения и определите, требуется ли сохранить уже установленное ПО. Проверьте удаление или прекращение назначений на тестовом компьютере штатным способом и убедитесь, что политика больше не назначает пакеты.
2. Снимите привязку только выделенной GPO после проверки области действия, политики обновления и зависимостей. Уберите поддержку SMB-публикации YES Desk, настройки `YESDESK_SOFTWARE_GPO_CONFIG`, `YESDESK_SOFTWARE_UNC`, `YESDESK_SOFTWARE_PILOT_*`, монтирование `gpo.json` и опцию самоутверждения из действующих override. Оставьте bind mount хранилища и архивы.
3. Проверьте активные SMB-сессии и конфигурацию общей Samba. Уберите только `software` и `software-pilot`, когда потребителей больше нет. Убедитесь, что Nginx и HTTPS-доставка работают с закрытыми SMB-ресурсами. Сохраните папки старых пакетов на период хранения.
4. Проверьте фактический источник Kerberos keytab, SPN, ротацию, DNS и зависимость от машинного аккаунта Samba. Проверьте свежую Managed Enrollment при перезапуске Management на стенде. Останавливайте Samba/Winbind только после подтверждения независимости Kerberos и других потребителей. Операция выхода сервера из домена требует отдельного согласования.
5. Сверьте членство, ACL и использования пилотной группы и Package Approvers по всему домену. Уберите выделенные права после подтверждения, что их не используют другие системы. Сохраните Deployment Admins и остальные действующие роли.
6. Архив брокера и исторические таблицы сохраните. Токены зарегистрированных агентов, SIDs, сертификаты TLS/LDAPS, конфигурацию Kerberos и синхронизацию AD не удаляйте. Legacy Auto Enrollment остаётся в коде для совместимости со старым **неменеджируемым** режимом и выключен для Managed Enrollment.

## Практическая приёмка

Все проверки в таблице выполняет владелец. Реальная Windows-приёмка этого коммита ещё не проводилась. Не переносите статус успешных проверок прежнего кандидата на новый без прогона.

| Сценарий | Что зафиксировать |
| --- | --- |
| Два MSI и portable | Один помощник рядом с Client, отсутствие helper в Agent MSI, совпадение SHA с build-артефактами, обновление поверх предыдущего 4.5.8 и сохранение ID |
| CMD и PowerShell | Доменная и недоменная машина оператора, Console и RDP, заблокированный экран, просмотр без управления, несколько вкладок, UTF-8/кириллица, вставка, resize, закрытие дочерних процессов, отсутствие окна на рабочем столе |
| Контекст терминала | `whoami`, `whoami /groups` и `$env:USERNAME` соответствуют оператору, а сервисные логи показывают ход запуска. Потеря прав отзывает доступ |
| Загрузка | Подписанный Bitrix24 x86 `24.0.37.92` размером 341344256 байт, неподписанный 7-Zip MSI x64 `23.01.00.0`, отказ от предупреждения, подтверждение и аудит, drag & drop, прогресс и отмена, превышение 512 МиБ |
| Проверка подписи | Доверенный пакет, недоверенная цепочка, повреждённая подпись и повреждение байтов после загрузки. Установка испорченных байтов не начинается |
| Назначение | Один и несколько пилотных компьютеров, явное подтверждение, сроки действия и повтор задания, отзыв Deployment Admins до начала установки, отключённый агент |
| Установка и обновление | Свежая установка MSI, обновление из того же семейства, отказ от той же или более новой установленной версии, проверенный 7-Zip EXE, коды установщиков и необходимость перезагрузки, подтверждение полной инвентаризацией |
| Удаление | Обычный машинный MSI без ручной записи, 7-Zip EXE со штатным удалением, причины запретов, защита Client/Agent и корпоративной политики, обновление инвентаризации и история |
| Сбой и откат | Потеря связи при передаче, отозванный доступ перед пуском, таймаут, завершение без результата, откат предыдущего API при оставленной 027, регистрация и история сохранены |
| Регрессии | AD + MFA, AD Sync и Kerberos, корпоративное подключение и отзыв прав, SSH/SFTP/RDP, процессы, службы, питание, диагностика, сеансы, уведомления, журналы |

Первый пилот ограничьте YESSPB-006. Стоящий отдельно прежний процесс установки самого YES Desk через внешний KSC или GPO сохраняется для развёртывания двух продуктовых MSI. Новый поток развёртывания пользовательского ПО его не использует.

## Повторная приёмка после исправлений

1. **Agent MSI.** Соберите оба затронутых Windows-компонента штатными командами выше. Сборка Agent выполняется из отдельной копии исходников текущего запуска. Скрипт проверяет порядок `RemoveExistingProducts` и `InstallFiles` и сверяет SHA-256 извлечённого EXE со свежей публикацией. На пилоте установите новую MSI поверх 4.5.8 с подробным журналом. Проверьте, что служба запущена и хеш файла по пути службы совпадает с выведенным при сборке.

   ```powershell
   Get-CimInstance Win32_Service -Filter "Name='YESDeskAgent'" | Select-Object Name,State,PathName
   Get-FileHash "$env:ProgramFiles\YES Desk Agent\YesDeskAgent.exe" -Algorithm SHA256
   Select-String -Path '<журнал_обновления_Agent_MSI>' -Pattern 'FindRelatedProducts|RemoveExistingProducts|InstallFiles|InstallServices|StartServices|Return value 3'
   ```

2. **Удаление MSI.** Откройте список программ YESSPB-006 и нажмите «Обновить список программ». Найдите 7-Zip с ProductCode `{23170F69-40C1-2702-2301-000001000000}` и используйте кнопку удаления в строке. Подтвердите результат в истории операций и в обновлённом списке. Подготовка допуска выполняется автоматически. Машинная регистрация проверяется через Windows Installer, а запись списка сопоставляется по ProductCode. Отдельно проверьте, что агент, клиент и ПО под действующей Windows Policy остаются защищёнными.
3. **Терминал.** Повторите запуск CMD и PowerShell с корректным паролем, затем отдельно с неверным. На принимающей станции проверьте постоянный журнал службы. Он хранит этапы и коды Windows без паролей, SID, имён каналов и содержимого терминала.

   ```powershell
   Get-Content "$env:windir\System32\LogFiles\YESDesk-Terminal.log" -Tail 40
   ```

   `pipe_create_*` относится к `CreateNamedPipeW`, `pipe_open_*` к `CreateFileW`, `pipe_connect_*` к `ConnectNamedPipe`, `pipe_pid_*` к проверке `GetNamedPipeClientProcessId`. Суффиксы `input` и `output` обозначают канал относительно helper. Первое появление `windows_auth_failed` отделяет отказ учётных данных от IPC. После достижения лимита 4 МиБ архивируйте журнал с правами администратора перед продолжением сбора.
4. **Bitrix24.** В Windows откройте свойства конкретного MSI, проверьте цепочки подписанта и службы отметок времени, серийные номера, отпечатки сертификатов и временную метку. Затем подтвердите тип отказа в Linux через ту же версию `osslsigncode`, которую использует Management. Проверяйте копию файла с тем же SHA-256. Системное хранилище Management задаётся явно как `/etc/ssl/certs/ca-certificates.crt`. Добавляйте только утверждённые корневые и при необходимости промежуточные сертификаты из доверенного источника. `YESDESK_SOFTWARE_SIGNING_CA` дополняет системный набор для подписанта. Необязательный `YESDESK_SOFTWARE_TSA_CA` указывает на отдельно смонтированный PEM для TSA. Без него TSA использует тот же объединённый набор, что подписант. Лог Management различает этапы `signer_chain`, `timestamp_chain`, `timestamp_signature` и `integrity`.

   ```powershell
   Get-AuthenticodeSignature -FilePath '<путь_к_Bitrix24.msi>' | Select-Object Status,StatusMessage,SignerCertificate,TimeStamperCertificate
   Get-FileHash '<путь_к_Bitrix24.msi>' -Algorithm SHA256
   ```

   ```bash
   osslsigncode --version
   osslsigncode verify -CAfile /etc/ssl/certs/ca-certificates.crt -TSA-CAfile /etc/ssl/certs/ca-certificates.crt -in '<путь_к_копии_Bitrix24.msi>'
   ```

   Повторите проверку с объединёнными PEM-файлами после согласованной настройки. Проверьте, что повреждённая копия отклоняется. Вердикт Windows может отличаться из-за доступных Windows промежуточных сертификатов и отличий в хранилищах доверия. Какой именно сертификат нужен для файла из приёмки, устанавливается по фактическому выводу проверки.

## Финальная повторная приёмка CMD, PowerShell и подписанных MSI

Пересоберите **Client** вместе с Terminal Helper и **Management API**. Для нового статуса доверия пакетов примените миграцию 028 в штатном порядке. Она расширяет допустимые состояния подписи и сохраняет старые строки, хеши и байты. Agent MSI остаётся совместимым.

### Терминал

Сначала можно собрать только helper на Windows командой ниже. В одобренной лабораторной консоли **LocalSystem** запустите пробу создания станции. Для пробы нужен SID доменного оператора. Она создаёт оконные объекты, читает ответ helper и закрывает процесс. Приёмка CMD и PowerShell выполняется отдельно через корпоративное подключение.

```powershell
cargo +1.75.0 build --locked --release --manifest-path tools/terminal-helper/Cargo.toml --target-dir target
$sid = [Security.Principal.SecurityIdentifier]::new('<SID_доменного_оператора>')
$bytes = [byte[]]::new($sid.BinaryLength)
$sid.GetBinaryForm($bytes, 0)
$probe = [Diagnostics.ProcessStartInfo]::new((Resolve-Path .\target\release\YesDeskTerminalHelper.exe).Path)
$probe.UseShellExecute = $false
$probe.CreateNoWindow = $true
$probe.RedirectStandardOutput = $true
$probe.RedirectStandardInput = $true
@('--provision-desktop', ('YESDesk-' + [guid]::NewGuid().ToString('N')), [Convert]::ToHexString($bytes)) | ForEach-Object { $probe.ArgumentList.Add($_) }
$process = [Diagnostics.Process]::Start($probe)
$process.StandardInput.Close()
if (!$process.WaitForExit(6000)) { $process.Kill(); throw 'Desktop provisioning timed out' }
$reader = [IO.BinaryReader]::new($process.StandardOutput.BaseStream)
[pscustomobject]@{ Frame = [Text.Encoding]::ASCII.GetString($reader.ReadBytes(4)); Windows = $reader.ReadInt32(); Exit = $process.ExitCode }
$process.Dispose()
```

Ответ `WIN1` с кодом 0 означает, что LocalSystem создал приватные оконную станцию и рабочий стол. `USR1` означает сбой загрузки USER32, `SCT1` — сбой создания станции, `SEL1` — сбой её выбора, `DCT1` — сбой создания рабочего стола. `IDN1` означает, что контекст провизионера не подтверждён как LocalSystem.

После установки Client запустите CMD и PowerShell с Console, RDP и заблокированным рабочим столом. Проверьте `whoami`, кириллицу, закрытие оболочки и отзыв доступа. В журнале ожидаются `desktop_provisioned`, успешные проверки PID обоих каналов, `desktop_verified` и `shell_ready`. `desktop_session` означает, что сеанс токена оператора отличается от сеанса запускающей службы. `desktop_user32` локализует сбой до загрузки USER32, `desktop_flags` и `desktop_name` относятся к проверке уже подключённых объектов. Файл журнала остаётся в `%windir%\System32\LogFiles\YESDesk-Terminal.log`.

### Подпись пакета

Загрузите Bitrix24 x86 24.0.37.92 и проверьте, что при недоверенной цепочке подлинная криптографическая подпись и контрольная сумма проходят проверку. Подтвердите показанное предупреждение одним администратором и проверьте аудит и статус в каталоге. Проверьте отказ при отмене диалога, загрузку неподписанного MSI после предупреждения и блокировку повреждённой копии. Свойства HTTPS, LDAPS и Kerberos используют прежние настройки. Добавление сертификата производителя в Linux для этого сценария не требуется. При недоступности средства проверки отобразится отдельная ошибка.
