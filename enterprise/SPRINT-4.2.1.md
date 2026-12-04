# YES Desk Sprint 4.2.1

## Сборка Windows x64

Из корня репозитория в PowerShell 7.2+ после [подготовки Windows-сборщика](../docs/YESDESK-WINDOWS-LOCAL-BUILD.md) выполните:

```powershell
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Build -BridgeMode Native -Ref HEAD
pwsh -NoProfile -File .\enterprise\agent\Build-Agent.ps1
```

Клиентская сборка сохраняет `YES_Desk-1.4.7-x86_64.msi` и `SHA256SUMS.txt` в `SignOutput`. Сборка агента сохраняет `YESDesk-Agent-x64.msi` и свой `SHA256SUMS.txt` в `artifacts`. Для пилота используются обычные неподписанные MSI. Сохраните оба исходных манифеста в доверенном хранилище сборок с контролируемой записью и получите их оттуда перед установкой. SHA-256 подтверждает соответствие пакета доверенному манифесту. Хеш, рассчитанный по уже скачанному MSI, сам по себе такого подтверждения не даёт.

## Установка на доменный Windows 10/11

1. Подготовьте x64 PowerShell 7.2+, доменную учётную запись с локальными правами администратора, доверенную цепочку HTTPS Management API и доступ до DC, Management API и транспортных серверов. Разместите MSI, их доверенные манифесты и скрипты `Install-YesDesk.ps1` и `Provision-Agent.ps1` в каталоге, доступном для записи администраторам. Сохраните оригинальные имена MSI из манифестов.
2. В повышенном PowerShell заполните параметры значениями вашего стенда. Укажите `RelayServer`, если используется отдельный адрес ретранслятора. Если транспорт требует существующий серверный публичный ключ, укажите его в `TransportPublicKey`. Установщик сохраняет уже настроенный ключ и остановится при несовпадении.

```powershell
$deploy = @{
    ClientMsi        = 'C:\YESDesk\client\YES_Desk-1.4.7-x86_64.msi'
    ClientManifest   = 'C:\YESDesk\client\SHA256SUMS.txt'
    AgentMsi         = 'C:\YESDesk\agent\YESDesk-Agent-x64.msi'
    AgentManifest    = 'C:\YESDesk\agent\SHA256SUMS.txt'
    Api              = $approvedManagementApi
    IdServer         = $approvedIdServer
    IdentityFile     = 'C:\YESDesk\enrollment-identity.json'
}
.\Install-YesDesk.ps1 @deploy
```

Сценарий проверяет доменное членство, SHA-256 и `UpgradeCode` обоих MSI до начала установки. Действующие политики Windows применяются при запуске Windows Installer. Он устанавливает клиент и агент по очереди в тихом режиме, запускает `YES Desk` и `YESDeskAgent`, настроенные на автоматический старт, и получает ID от транспортной службы. Конфигурация Management API для клиента записывается в защищённый HKLM, для агента её создаёт `Provision-Agent.ps1`. DNS-имя и SID берутся из компьютерной учётной записи AD. Опция `-PrepareOnly` позволяет разнести установку и регистрацию по времени. При повторном запуске укажите те же утверждённые параметры и уберите `-PrepareOnly`.

3. Для новой регистрации передайте сгенерированный `enrollment-identity.json` оператору по внутреннему защищённому каналу. Он содержит идентификаторы машины и ID, поэтому доступ к нему ограничьте участниками пилота. Оператор запускает существующую команду из приватного терминала. В примере `db_network` и `database_file` берутся из сведений о стенде, `management_image` — локальный образ с `provision.py`, а `identity_file` — абсолютный путь к полученному файлу.

```sh
docker run --rm -it --pull never --network "$db_network" \
  --env YESDESK_DATABASE_URL_FILE=/run/yesdesk-secrets/database-url \
  --mount "type=bind,source=$database_file,target=/run/yesdesk-secrets/database-url,readonly" \
  --mount "type=bind,source=$identity_file,target=/run/yesdesk/enrollment-identity.json,readonly" \
  "$management_image" python provision.py enroll-windows-device /run/yesdesk/enrollment-identity.json
```

Код действует 10 минут, привязан к этой записи и погашается после успешного запроса. Передайте его индивидуально по утверждённому защищённому каналу и введите в скрытое приглашение установщика. Вывод команды с кодом держите в приватном терминале без записи экрана и журналирования вывода. Агент получает токен по HTTPS и хранит его с DPAPI `LocalMachine` в каталоге `%ProgramData%\YESDeskAgent` с доступом SYSTEM и администраторов. При отклонённом коде или потере ответа до записи токена заново выпустите код для той же идентичности и повторите установщик. Проверьте этап и HTTP-статус в отчёте. При наличии действующего токена установщик использует его и ждёт свежий heartbeat. Для ранее установленного единого пакета используйте [процедуру миграции](pilot/EXISTING-INSTALLATION-MIGRATION.md).

4. Для последующего массового развёртывания используйте поддерживаемый `-Broker <HTTPS-url> -CertificateIssuer <issuer DN>` вместе с существующим [брокером регистрации и доменными машинными сертификатами](https://github.com/B1ssmuth/rustdesk/blob/c7d0ad1/enterprise/UNIFIED-WORKSPACE.md). Сначала подготовьте индивидуальные сопоставления устройства и сертификата, профиль выдачи сертификатов и проверку клиентской цепочки на брокере. Такой запуск работает без интерактивного кода. Общий секрет в MSI для этого не требуется.

## Приёмка после установки

Статус `inventory_accepted` в отчёте означает, что агент получил успешный ответ на свежий запрос инвентаризации и локально имеет защищённый токен. Выполните на целевом ПК:

```powershell
Get-Service 'YES Desk', YESDeskAgent | Select-Object Name, Status, StartType
Get-Content "$env:ProgramData\YESDeskAgent\deployment-status.json"
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'YESDeskAgent' } -MaxEvents 10
```

На рабочем месте оператора запустите проверку каталога с тем же файлом идентичности и ожидаемыми значениями. Для проверки отображения ФИО сотрудник должен войти в Windows и работать в активном сеансе. Скрипт запрашивает учётные данные оператора и TOTP интерактивно.

```powershell
.\Confirm-YesDeskDeployment.ps1 -Api $approvedManagementApi `
    -IdentityFile .\enrollment-identity.json -ExpectedHotel $hotel -ExpectedEmployee $displayName
```

На двух Windows-клиентах выполните соединение из поля быстрого подключения, затем из каталога. В каждой теме проверьте, что обе кнопки видны, отказ закрывает запрос, а разрешение открывает сеанс. В режиме «только пароль» проверьте недоступность кнопки и пояснение. На тестовой машине остановите только `YESDeskAgent`, дождитесь устаревания heartbeat и повторите обычное подключение по ID из каталога. Сверьте, что карточка не показывает активного сотрудника, предупреждает о неизвестной доступности транспорта и сохраняет возможность попытки подключения. Запустите агент и убедитесь в восстановлении heartbeat. Для чистой VM также повторите один отказ регистрации с новым кодом и проверьте права на каталог агента с помощью `Get-Acl`.

На зарегистрированной доменной VM повторите запуск `Install-YesDesk.ps1` с теми же MSI и их манифестами. Затем запустите его с более новыми MSI обоих семейств и их исходными манифестами. После каждого запуска ожидайте `inventory_accepted`, прежний `yesdesk_id` в отчёте и свежий heartbeat у той же записи каталога. Установщик сверяет ID и содержимое защищённого файла `agent.token` до и после установки. Сверьте также открытый ключ устройства и установленные версии в Windows.

## AD на sctgdesk

Установку выполняет администратор `sctgdesk` в согласованное окно. Задание использует уже доступный образ `yesdesk-management-api:sprint411-test` и запускает в нём `ad_sync.py` из этого коммита с теми же зависимостями. Оно создаёт только одноразовый контейнер `yesdesk-ad-sync-job` и удаляет его по завершении. Параллельные запуски одной службы объединяет systemd, одинаковое имя контейнера блокирует конкурирующий запуск оболочки, а транзакционная блокировка PostgreSQL защищает снимок от параллельного запуска `ad_sync.py`.

Сверьте сети и пути существующих подключённых файлов. Эти команды не выводят значения секретов:

```sh
sudo docker image inspect --format '{{.Id}} {{.Config.User}}' yesdesk-management-api:sprint411-test
sudo docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' yesdesk-management-api-411-candidate
sudo docker inspect --format '{{range $name, $_ := .NetworkSettings.Networks}}{{println $name}}{{end}}' yesdesk-management-db-1
sudo docker inspect --format '{{range .Mounts}}{{println .Source .Destination}}{{end}}' yesdesk-management-api-411-candidate
```

Выберите сеть, в которой разрешается имя PostgreSQL из существующего файла DSN, и сеть с DNS и маршрутом к `YES-DC-01.mcm.ru:636`. Подставьте исходные пути файлов DSN, пароля LDAP, корпоративного CA и существующих правил OU в [пример окружения](ops/ad-sync-docker.env.example). Файлы должны быть доступны на чтение UID/GID рабочего образа. Сохраните действующие права доступа и подключайте их read-only. DSN должен ссылаться на сервер БД внутри Docker-сети. Файлы с секретами остаются на сервере. Сохраните правила OU, использовавшиеся в последнем успешном импорте.

Из корня checkout на сервере выполните:

```sh
sudo mkdir -p /usr/local/libexec /etc/yesdesk
sudo install -m 0755 enterprise/ops/yesdesk-ad-sync-docker /usr/local/libexec/yesdesk-ad-sync-docker
sudo install -m 0644 enterprise/management/ad_sync.py /usr/local/libexec/yesdesk-ad_sync.py
sudo install -m 0644 enterprise/ops/yesdesk-ad-sync.{service,timer} /etc/systemd/system/
sudo install -m 0600 enterprise/ops/ad-sync-docker.env.example /etc/yesdesk/ad-sync-docker.env
sudoedit /etc/yesdesk/ad-sync-docker.env
sudo systemd-analyze verify /etc/systemd/system/yesdesk-ad-sync.{service,timer}
sudo systemctl daemon-reload
sudo systemctl start yesdesk-ad-sync.service
sudo journalctl -u yesdesk-ad-sync.service -n 50 --no-pager
sudo systemctl enable --now yesdesk-ad-sync.timer
systemctl list-timers --all yesdesk-ad-sync.timer
systemctl status yesdesk-ad-sync.timer
```

Таймер запускается в `:00` и `:30` по времени сервера и догоняет пропущенный запуск после простоя. Для ручного запуска используйте `sudo systemctl start yesdesk-ad-sync.service`. В журнале видны начало прогона, число компьютеров, пользователей и OU либо категория ошибки. Ошибка LDAP, TLS или записи оставляет прошлый снимок. При отказе подключения к PostgreSQL в журнал записывается ошибка, а сохранённое в БД время последнего успеха можно прочитать после восстановления связи:

```sh
sudo bash -c 'set -a; source /etc/yesdesk/ad-sync-docker.env; set +a; exec /usr/local/libexec/yesdesk-ad-sync-docker status'
sudo journalctl -u yesdesk-ad-sync.service --since today --no-pager
```

Для остановки расписания используйте `sudo systemctl disable --now yesdesk-ad-sync.timer`. Чтобы остановить текущий импорт, отдельно выполните `sudo systemctl stop yesdesk-ad-sync.service`. При восстановлении прежней версии unit-файлов выполните `sudo systemctl daemon-reload`.
