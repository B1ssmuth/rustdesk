# YES Desk 4.5.8. Пилотная поддержка RDS

Ветка `feature/yesdesk-4.5.8-rds`, база `739d3fc4`. Инструкция для владельца. До испытаний на Server 2019 и 2016 подключайте только тестовый хост.

## Границы доступа

На сервер устанавливают те же Client MSI и Agent MSI. Служба Agent одна на машину, получает идентичность установленного Client, обновляет инвентаризацию примерно каждые 30 секунд и при смене сеансов. При подтверждении RDS собираются машинные MSI и EXE. Сбор пользовательских регистраций и AppX пропускается. Отдельный экземпляр мониторинга для сотрудника не создаётся. Фактическое число процессов Client и потребление ресурсов нужно измерить на сервере.

AD Sync записывает ОС и флаги учётной записи в ad_workstations. До первого обновления с классификацией действует прежний каталог. После обновления в нём остаются Windows 10/11 и подтверждённые вручную RDS. Тип server в БД обозначает кандидата. Допуск действует через eligible_rds и live_rds. Объекты без подтверждения ОС, отключённые, инфраструктурные и DC в обычный каталог не попадают. Сведения о компьютерах и истории сохраняются независимо от представления. Стандартные Windows Server в OU Servers можно искать в «Управлении RDS». Правила OU и имени ОС не позволяют установить фактическое назначение любого сервера. До одобрения проверьте роль на самом хосте.

| Группы IT / Deployment / Server | Каталог рабочих станций | RDS |
|---|---|---|
| — | Нет входа оператора | Нет |
| IT | Да | Поддержка |
| Deployment | Только подбор для установки | Нет |
| Server | Нет | Администрирование |
| IT + Deployment | Да | Поддержка |
| IT + Server | Да | Администрирование |
| Deployment + Server | Только подбор для установки | Администрирование |
| Все три | Да | Администрирование |

Поддержка включает поиск, список сеансов, уведомление, просмотр и управление через Shadow, обзор и базовый мониторинг. Администрирование дополнительно включает привязку к отелю, отзыв, журналы, историю, диагностику, процессы, службы, отключение и завершение сеанса, питание и просмотр машинных программ. Действуют прежние проверки Windows и переключатель YESDESK_AGENT_POWER_ENABLED. Для RDS исключены политики рабочих станций, установка и удаление ПО, файловый канал, терминалы и прямой входящий рабочий стол YES Desk. Обычная RDP-аутентификация независима от YES Desk.

## Сборка владельцем

Используйте чистую копию ветки с проверенным SHA. В PowerShell 7 укажите путь к действующей клиентской конфигурации и публичный ключ обслуживания в переменных текущей консоли. Порядок подготовки инструментов приведён в [BUILD](BUILD.md). Скрипт Client выпускает одновременно MSI и portable.

~~~powershell
git rev-parse HEAD
pwsh -NoProfile -File .\scripts\check-yesdesk-packaging.ps1
cargo +1.75.0 check --locked --lib --features hwcodec,vram,flutter --target x86_64-pc-windows-msvc
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Build -BridgeMode Native -Ref HEAD -EnterpriseConfig $env:CLIENT_CONFIG -Cleanup
pwsh -NoProfile -File .\enterprise\agent\Build-Agent.ps1 -MaintenancePublicKey $env:MAINTENANCE_PUBLIC_KEY -Cleanup
~~~

Сборка образа API и AD Sync из корня того же checkout на Linux

~~~bash
new_image="yesdesk-management:4.5.8-$(git rev-parse --short HEAD)"
docker build --platform linux/amd64 -t "$new_image" enterprise/management
~~~

## Переход с da03837 и миграций по 031

1. Сначала испытайте переход на копии. Подготовьте снимок ВМ, [дамп PostgreSQL](MAINTENANCE.md), старый образ, параметры контейнеров, сети, секреты, сертификаты, keytab, настройки AD Sync и прежние пакеты. Дождитесь завершения активных операций. Приостановите расписание синхронизации.
2. Примените 032_native_job_device_expiry.sql и 033_managed_rds_hosts.sql штатным migrate.py из нового образа. 032 создаёт индекс, 033 добавляет столбцы, индекс текущих владельцев, таблицы managed_rds_hosts, rds_shadow_requests и представления. Запланируйте окно для блокировок DDL. Не удаляйте строки schema_migrations или windows_sessions.
3. Обновите API и задание AD Sync одним образом. Сохраните параметры существующего запуска. Дополнительных портов YES Desk, переменных приложения и групп нет. Нужен прежний режим YESDESK_MANAGED_ACCESS=domain, YESDESK_AD_BASE=DC=mcm,DC=ru, Kerberos и LDAPS. Проверьте право чтения operatingSystem, objectSid, userAccountControl и DNS. Не изменяйте GPO или Firewall в рамках обновления.
4. Выполните полный AD Sync. Проверьте SQL ниже до допуска операторов. Если ОС не заполняется, остановите пилот. Запуск с прежним образом AD Sync после обновления может вернуть каталог без классификации.
5. Обновите клиент оператора и оба MSI на тестовом хосте. Сначала Management, затем Agent. Старые агенты рабочих станций поддерживаются. Новый Agent передаёт поля, неизвестные старому API.

Для существующего Compose из enterprise/compose.yaml используйте исходные COMPOSE_PROJECT_NAME, COMPOSE_FILE со всеми наложениями, YESDESK_CONFIG и прежний env-file. Перед остановкой проверьте docker compose ps. Переменная new_image должна указывать на уже загруженный образ. Команды выполнять в одной Bash-сессии.

~~~bash
set -eu
: "${COMPOSE_PROJECT_NAME:?}" "${COMPOSE_FILE:?}" "${YESDESK_CONFIG:?}" "${new_image:?}"
docker compose config -q
docker compose ps
umask 077
state=$(mktemp -d "$HOME/yesdesk-rds.XXXXXXXX")
base=$COMPOSE_FILE
old=$(docker inspect -f '{{.Image}}' "$(docker compose ps -q api)")
previous="yesdesk-management:before-rds-$(date -u +%Y%m%d%H%M%S)"
docker tag "$old" "$previous"
docker image inspect "$new_image" --format '{{.Id}}'
printf 'services:\n  api:\n    image: "%s"\n  migrate:\n    image: "%s"\n' "$new_image" "$new_image" > "$state/update.yaml"
printf 'services:\n  api:\n    image: "%s"\n  migrate:\n    image: "%s"\n' "$previous" "$previous" > "$state/rollback.yaml"
echo "$state"
docker compose exec -T db pg_dump -Fc -U yesdesk -d yesdesk > "$state/before.dump"
docker compose exec -T db pg_restore -l < "$state/before.dump" > "$state/contents.txt"
docker compose stop api
export COMPOSE_FILE="$base:$state/update.yaml"
docker compose run --rm --no-deps --pull never migrate
docker compose up -d --no-deps --no-build --pull never api
curl --retry 10 --retry-connrefused --retry-delay 2 -fsS "http://127.0.0.1:${YESDESK_HTTP_PORT:-18083}/health/ready"
curl -fsS https://desk.yesapart.com/management/health/ready
~~~

Если AD Sync использует окружение и mounts API, выполните команды ниже. При отдельном контейнере сохраните прежнюю команду, параметры доступа к AD и тома, заменив образ. Сохраните ссылку на update.yaml в действующей конфигурации и возобновите расписание.

~~~bash
docker compose exec -T api python ad_sync.py
docker compose exec -T api python ad_sync.py --status
docker compose exec -T db psql -X -v ON_ERROR_STOP=1 -U yesdesk -d yesdesk <<'SQL'
SELECT name FROM schema_migrations ORDER BY name DESC LIMIT 3;
SELECT successful_at,result,computer_count FROM ad_sync_status;
SELECT device_class,count(*) FROM ad_workstations GROUP BY 1;
SELECT fqdn,hotel,verified_until,verification_failed,revoked_at FROM managed_rds_hosts;
SELECT d.hostname,d.session_snapshot,d.sessions_at,w.state,count(*)
FROM devices d JOIN windows_sessions w ON w.device_id=d.id AND w.current
JOIN eligible_rds r ON r.device_id=d.id GROUP BY 1,2,3,4;
SQL
~~~

Если API установлен через docker run, сохраните исходный контейнер остановленным под резервным именем. Используйте [действующую схему замены контейнера](DEPLOYMENT.md#если-контейнер-создан-через-docker-run). Команда миграции применит оба файла. Запустите новый образ с исходными алиасами, секретами, портами, сетями и mounts. Проверьте health/ready, выполните python /srv/management/ad_sync.py с параметрами действующего задания и те же SQL-проверки.

## Пилот Windows Server 2019

В административной Windows PowerShell на сервере проверьте роль RDSH и отсутствие роли контроллера домена и Hyper-V. Значение ProductType должно быть 3, TerminalServerMode должно быть 1. Используйте FQDN конкретного Session Host, без псевдонима фермы.

~~~powershell
Get-WindowsFeature RDS-RD-Server,Hyper-V,AD-Domain-Services
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,ProductType
Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TerminalServiceSetting | Select-Object TerminalServerMode
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name TSAppCompat
quser
~~~

1. Server-Admins открывает каталог, «Управление RDS», ищет имя в AD, сверяет FQDN, ОС и OU, выбирает отель и при необходимости отображаемое имя. Предварительная запись до установки не предоставляет доступ. При изменении SID, GUID, DNS, MachineGuid или ключа не переиспользуйте прежнее разрешение без расследования.
2. Доставьте оба пакета и манифесты с проверенными SHA-256 по [инструкции KSC](KSC-DEPLOYMENT.md). Используйте прежнюю команду Install-YesDesk.ps1 с параметрами принятого пилота. Сначала Client, затем Agent. Portable на стороне сервера не заменяет службу. После регистрации ожидайте обновления Agent и каталога.

~~~powershell
Get-Service 'YES Desk',YESDeskAgent,YESDeskMaintenance
Get-Content "$env:ProgramData\YESDeskAgent\deployment-status.json"
Get-Process | Where-Object ProcessName -match 'yesdesk|yes desk' | Select-Object ProcessName,Id,SessionId,CPU,WorkingSet64
~~~

3. Дождитесь подтверждения машинным Kerberos, проверки роли, привязки SID, GUID, хеша регистрации и ключа Client. Срок допуска две минуты. Убедитесь, что выбранная машина появилась в правильном отеле. Новое имя без прежнего SID доступ не даёт. Наличие регистрации Client определяется по подтверждённому ключу и ID, отдельного heartbeat Client нет.
4. В карточке выберите активный RDP-сеанс по сотруднику, логину и номеру. Используйте «Просмотр» или «Управление». На недоменном ПК подключите VPN и проверьте корпоративный DNS. Windows CredUI предлагает логин оператора. Используйте личный UPN или DOMAIN\\login. Запуск системного mstsc.exe использует LOGON_NETCREDENTIALS_ONLY. Успешный запуск процесса ещё не подтверждает пароль или подключение. Запись пароля в хранилище не запрашивается.
5. Проверьте обязательное согласие в действующей политике Windows. При отсутствии запроса согласия остановите пилот. YES Desk не включает обход запроса. Для отказа и ошибок аутентификации авторитетны Windows и журналы RDS. Сопоставьте время, операторов и сервер с журналом YES Desk.

## Матрица реальной приёмки

Выполните каждый сценарий сначала на Server 2019, затем на Server 2016. Отметьте результат каждого отдельно. Ни один сценарий этой сборки на Windows разработчиком не подтверждён.

| Сценарий | Критерий |
|---|---|
| Каждая строка матрицы групп, отзыв в AD, истечение MFA | Права соответствуют таблице, новые запросы после отзыва запрещены |
| Windows 10/11, обычный Server, DC, NAS, Hyper-V, отключённый объект | Станции работают как прежде, инфраструктурные устройства скрыты, ручной допуск не открывает доступ без роли RDSH |
| Установка, повторная установка той же версии, перезагрузка | Один Agent, сохранены ID и регистрация, пользователи не запускают собственный мониторинг |
| 30–50 сотрудников и 128 тестовых сеансов | Сверить с quser, отдельные строки и состояния, простой, прокрутку, CPU и память до и после входа |
| Одинаковый сотрудник на ПК и в двух сеансах RDS | Поиск по ФИО и логину возвращает устройства и номера, отключённый сеанс доступен для просмотра сведений |
| Ошибка WTS одного пользователя, ошибка всего снимка | Сохранены предыдущие записи, отмечена неполнота, устаревшие сеансы не допускают Shadow |
| RDP reconnect, logoff и повторное использование ID | Изменение SID или времени входа до проверки отменяет запуск, нет выбора другого сотрудника |
| Два оператора и разные сотрудники одного RDS | Одновременный просмотр и управление независимы, у каждого сотрудника свой запрос согласия |
| VPN, доменный и недоменный ПК, неверный пароль, отказ, потеря сети | Нет обхода Windows, секретов в аргументах, выводе и аудите, запуск не считается подключением |
| Прямое подключение по ID, файлы, терминалы, ПО всеми тремя ролями | На RDS закрыто, включая прямой вызов API и повтор подписанного задания |
| Уведомить, отключить, завершить, служба и процесс на тестовых объектах | Уведомление доступно поддержке, остальные изменения только Server-Admins, учитываются права Windows |
| Питание только на пустой тестовой ВМ | Подтверждение с именем хоста и числом работающих пользователей, журнал и повторный heartbeat |
| Отзыв сервера, остановка агента, подмена идентичности | Новые действия запрещены, без перехода к правам рабочей станции |

Ограничения. MSTSC принимает номер сеанса. Agent проверяет отпечаток ID, SID и времени входа непосредственно перед выдачей параметров. Атомарной привязки между последней проверкой и обработкой команды Windows нет. Если Windows уже запустила Shadow, отзыв допуска в API сам по себе не закрывает внешний процесс. События запуска и выхода отправляет работающий клиент, при обрыве связи или закрытии клиента финальная запись может отсутствовать. Число сеансов в снимке ограничено 128. Более крупный снимок помечается частичным. Оценивать готовность к массовому внедрению только по тестам API нельзя.

## Откат

Остановите новые подключения, закройте Shadow, отзовите допуски и приостановите AD Sync. Сначала верните прежние Agent и Client на рабочих станциях из сохранённого комплекта. На тестовом RDS верните исходный снимок или удалите пилотные компоненты по [инструкции KSC](KSC-DEPLOYMENT.md). Прежний Client не обеспечивает новую защиту от прямого входа по ID. Не оставляйте его на RDS. Верните предыдущий образ API и AD Sync с исходным окружением.

~~~bash
export COMPOSE_FILE="$base:$state/rollback.yaml"
docker compose up -d --force-recreate --no-deps --no-build --pull never api
curl --retry 10 --retry-connrefused --retry-delay 2 -fsS "http://127.0.0.1:${YESDESK_HTTP_PORT:-18083}/health/ready"
~~~

Возобновите прежнее расписание, проверьте внешний API, AD + MFA и старую рабочую станцию. Сохраните добавленные объекты БД и историю. Не выполняйте DROP или откат данных поверх новых операций. При аварийном восстановлении разверните дамп в отдельной БД и согласуйте потерю записей после момента копии.
