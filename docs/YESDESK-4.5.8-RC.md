# YES Desk 4.5.8. Кандидат на практическую приёмку

Кандидат в локальной ветке `release/yesdesk-4.5.8` объединяет стабилизацию терминала из `3792044e163d800719674cb15f42135053e64786` и изменения рабочих станций из `c922c3d58020f30e98442bcc4478ccb7102674b3`. Первый коммит уже является предком второго. Код терминала в кандидате совпадает с исходной веткой исправления.

Фокус релиза — рабочие станции. Развитие инфраструктурных функций приостановлено, существующие функции сохранены. При подготовке кандидата обновлён пример подключения необязательного PEM в Docker Compose.

## Локальная сборка для владельца

Откройте checkout по SHA кандидата на Windows x64. Используйте один конфиг корпоративного Client и один commit для сборки и последующей приёмки. Предварительная диагностика проверяет настроенное окружение.

```powershell
pwsh -NoProfile -File .\\scripts\\build-windows-local.ps1 -Diagnostic -Ref HEAD
pwsh -NoProfile -File .\\scripts\\build-windows-local.ps1 -Build -BridgeMode Native -Ref HEAD
pwsh -NoProfile -File .\\enterprise\\agent\\Build-Agent.ps1
```

Команда Client выдаёт `YES_Desk-4.5.8-x86_64.msi` и `YES_Desk-4.5.8-x86_64.exe` в каталоге `runs/<запуск>/SignOutput`. Команда Agent публикует `YesDeskAgent.exe` и собирает `YESDesk-Agent-x64.msi` в каталоге `runs/agent-<запуск>/artifacts`. Скрипты выводят фактические пути и создают `SHA256SUMS.txt`. Для установленного пилота используйте Client MSI. Для сборки Agent важен активный checkout, поскольку скрипт не принимает `-Ref`.

Если действует отдельный корпоративный файл Dart define, передайте его исходным способом через `-EnterpriseConfig '<абсолютный_путь_к_конфигурации_сборки>'`. Правила подготовки среды описаны в [инструкции локальной сборки](YESDESK-WINDOWS-LOCAL-BUILD.md).

## Подготовка Management на Ubuntu

Соберите образ из корня checkout кандидата на машине сборки владельца. Доставьте образ на пилотный сервер действующим способом. Перед обновлением убедитесь, что ожидаемый образ присутствует локально.

```bash
docker build --platform linux/amd64 -t yesdesk-management:4.5.8 enterprise/management
docker image inspect yesdesk-management:4.5.8 --format '{{.Id}} {{.Architecture}}'
```

На сервере используйте то же имя проекта Compose, каталог проекта, env-файл, профили и порядок всех действующих `-f`. Сохраните исходные файлы Compose, env-файл, закрытые файлы секретов, конфигурацию reverse proxy, сети, тома, состояние AD Sync и каталог пакетов. Храните резервные копии с правами владельца. Новый override задаёт только образ и способ его получения. PostgreSQL, сети, монтирования, секреты, порты и настройки AD остаются из исходных файлов Compose.

Для примера в Bash определите массив с действующими параметрами запуска. Замените условные значения своими, сохранив полный список исходных файлов и параметров.

```bash
DC=(docker compose --project-name '<проект>' --project-directory '<каталог>' --env-file '<env-файл>' -f '<основной-файл>' -f '<действующий-override>')
umask 077
"${DC[@]}" config --quiet
"${DC[@]}" ps
OLD_API_IMAGE=$(docker inspect --format '{{.Image}}' "$("${DC[@]}" ps -q api)")
docker image tag "$OLD_API_IMAGE" yesdesk-management:4.5.7-rollback
```

Сохраните согласованные снапшот и дамп базы с текущим состоянием тома пакетов. Приостановите AD Sync и выдачу новых заданий на время обслуживания. Для PostgreSQL из `enterprise/compose.yaml` команды дампа и проверки заголовка архива выглядят так. Для внешней PostgreSQL примените штатную процедуру резервного копирования с теми же правилами восстановления.

```bash
"${DC[@]}" exec -T db sh -c 'PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")" exec pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > yesdesk-before-4.5.8.dump
"${DC[@]}" exec -T db pg_restore -l < yesdesk-before-4.5.8.dump > yesdesk-before-4.5.8.contents
```

Запишите следующий отдельный override `yesdesk-4.5.8-image.yaml` в каталоге проекта. `!reset null` удаляет унаследованный `build:` в Docker Compose 2.40.3. Используйте абсолютный путь к override и проверьте его текущей версией Docker Compose.

```yaml
services:
  api:
    image: yesdesk-management:4.5.8
    build: !reset null
    pull_policy: never
  migrate:
    image: yesdesk-management:4.5.8
    build: !reset null
    pull_policy: never
```

Примените миграцию к копии базы до пилота. В окне обслуживания выполните следующий порядок. Мигратор использует существующий DB secret и сеть. Команды запускают только мигратор и заменяют API. Для отдельно настроенного AD Sync укажите тот же новый образ через его действующий override и сохраните окружение и расписание.

```bash
RC=("${DC[@]}" -f '<абсолютный-путь>/yesdesk-4.5.8-image.yaml')
"${RC[@]}" config --quiet
"${DC[@]}" stop api
"${RC[@]}" run --rm --no-deps --pull never migrate
"${RC[@]}" exec -T db sh -c 'PGPASSWORD="$(cat "$POSTGRES_PASSWORD_FILE")" exec psql -v ON_ERROR_STOP=1 -At -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT name FROM schema_migrations ORDER BY name"' | grep -Fx 026_unsigned_msi_pilot.sql
"${RC[@]}" up -d --no-deps --no-build --pull never api
"${RC[@]}" ps api
curl -fsS 'https://<действующий-адрес-API>/health/live'
curl -fsS 'https://<действующий-адрес-API>/health/ready'
curl -fsS 'https://<действующий-адрес-API>/openapi.json' | python3 -c 'import json,sys; assert json.load(sys.stdin)["info"]["version"] == "4.5.8"'
```

`/health/ready` проверяет базовую схему. Наличие 026 подтверждайте отдельным SQL-запросом выше. Проверьте прежнюю сессию AD + TOTP, каталог, аудит и журналы API. Выполните один контролируемый AD Sync с действующим конфигом, затем восстановите его расписание.

## Software Deployment и GPO

| Назначение | Переменные и формат |
| --- | --- |
| Путь пакетов | `YESDESK_SOFTWARE_DATA_HOST=/srv/yesdesk/software` в окружении Compose. Шаблон монтирует путь в `/srv/software` и задаёт `YESDESK_SOFTWARE_STORAGE=/srv/software` внутри API. |
| Обычный UNC | `YESDESK_SOFTWARE_UNC` задаётся в действующем env-файле API. Пример значения в dotenv с буквальными обратными слешами — `YESDESK_SOFTWARE_UNC='\\\\sctgdesk.mcm.ru\\software'`. |
| Конфигурация области | `YESDESK_SOFTWARE_GPO_CONFIG_HOST=/opt/yesdesk-enterprise/software/gpo.json` в окружении Compose. Шаблон монтирует файл только для чтения и задаёт `YESDESK_SOFTWARE_GPO_CONFIG=/run/software/gpo.json`. |
| Пилот | `YESDESK_SOFTWARE_SINGLE_APPROVER_PILOT=0` по умолчанию. При явном включении `YESDESK_SOFTWARE_PILOT_SCOPE` совпадает с `id` пилотной области. `YESDESK_SOFTWARE_PILOT_UNC='\\\\sctgdesk.mcm.ru\\software-pilot'` указывает на отдельный ресурс. |
| Корпоративное доверие | Для действующего PEM добавьте `compose.software-signing.yaml` после `compose.software.yaml` и задайте `YESDESK_SOFTWARE_SIGNING_CA_HOST`. Override монтирует файл только для чтения и задаёт `YESDESK_SOFTWARE_SIGNING_CA`. Без override и переменной внутри API действует системное хранилище доверия. При собственной схеме монтирования оставьте рабочий PEM и путь из действующей конфигурации. |

Расположите `private`, `published` и `pilot` под одним корнем. Контейнер API работает с UID/GID 65532:65532. Опубликованные файлы должны читаться учётными записями целевых машин через SMB. Запись оставьте только на локальном пути Management.

`gpo.json` содержит `domain_dn` и массив `scopes`. Область содержит `id`, `label`, `gpo` как UUID, `link_ou` как DN подразделения, `group` как DN группы и необязательное `pilot` как булево значение. `id`, `gpo` и `group` уникальны, OU и группа находятся в указанном домене. Для подготовленной GPO сверяйте UUID `1f02a0f3-317a-452f-ac16-f7979ee56092`, действительные DN из AD и включение YESSPB-006 в выделенную группу. Имя GPO из GPMC показывается при живой проверке, в JSON используется UUID. [Пример формата](../enterprise/software-gpo.example.json)

Проверку штатными функциями внутри уже обновлённого API можно выполнить без вывода секретов. Если пилот включён, скрипт также проверит отдельный ресурс и соответствие области.

```bash
"${RC[@]}" exec -T api python -c 'import os; from software_deployment import storage,pilot_scope_id,pilot_storage; from software_gpo import configuration; root,unc=storage(); assert all(os.access(root / p,os.R_OK|os.W_OK|os.X_OK) for p in ("private","published")); _,scopes=configuration(); assert scopes; pilot=pilot_scope_id(); assert os.getenv("YESDESK_SOFTWARE_SINGLE_APPROVER_PILOT")!="1" or (pilot and any(s.id==pilot and s.pilot for s in scopes) and pilot_storage()); print("Storage and GPO configuration OK")'
```

После локальной проверки конфигурации выполните живую проверку области в интерфейсе. На пилотной Windows повторите чтение UNC в машинном контексте и сверку SHA-256 опубликованного пакета. В текущей задаче проверены шаблон Compose и валидаторы c локальным стендом. Фактический Ubuntu, SMB, AD и GPMC остаются этапом приёмки.

## Откат API на 4.5.7

На одноразовой PostgreSQL проверен запуск точного API 4.5.7 поверх схемы после 026 без отката SQL. 026 меняет ограничение пилотного утверждения и оставляет старые поля. Запуск API 4.5.7 не отменяет созданные пакеты, назначения и файлы. Сверьте новые назначения неподписанных пакетов до отката. На пилоте их нужно штатно снять через GPMC и подтвердить итог в инвентаризации, пока доступен API 4.5.8. Исторические записи и файлы сохраняйте согласованно.

1. Приостановите выдачу новых заданий и AD Sync. Сохраните послеобновлённое состояние базы, пакетов и аудита.
2. Для отката одного API создайте такой же временный override образа, укажите в сервисах `api` и `migrate` ранее сохранённый `yesdesk-management:4.5.7-rollback`. Верните исходный порядок Compose и исходные настройки доверия, включая прежний PEM, если он использовался. Применённую 026 оставьте в базе.
3. Запустите только API и проверьте readiness, OpenAPI 4.5.7, вход AD + TOTP, состояние зарегистрированной пилотной машины и чтение ранее утверждённых пакетов.

```bash
ROLLBACK=("${DC[@]}" -f '<абсолютный-путь>/yesdesk-4.5.7-image.yaml')
"${ROLLBACK[@]}" config --quiet
"${ROLLBACK[@]}" up -d --no-deps --no-build --pull never api
curl -fsS 'https://<действующий-адрес-API>/health/ready'
curl -fsS 'https://<действующий-адрес-API>/openapi.json' | python3 -c 'import json,sys; assert json.load(sys.stdin)["info"]["version"] == "4.5.7"'
```

Для возврата к точному состоянию до обновления остановите писателей и восстановите согласованный снимок PostgreSQL и томов. Это удалит последующие изменения из восстановленного состояния. Политики AD/GPO и фактическое состояние Windows восстанавливаются отдельно. При откате Client и Agent используйте исходные установщики и правила сохранения регистрации из [процедуры 4.5.7](YESDESK-4.5.7-DEPLOYMENT.md).

## Автоматические проверки кандидата

| Проверка | Результат |
| --- | --- |
| Management 4.5.8 на одноразовой PostgreSQL | 48 успешно, 3 пропущены без LDAPS-стенда. |
| Откат Management 4.5.7 | Миграция 025 → 026 применена дважды на копии, запись миграции осталась единственной. Подписанный пакет сохранился, схема приняла новую пилотную запись неподписанного MSI. Точный код 4.5.7 открыл API на обновлённой базе. Успешны 16 тестов развёртывания и корпоративного доступа. |
| Совместимость | Совпали пути OpenAPI, схемы заданий, опроса, результатов и инвентаризации, а также схемы Kerberos-конверта и машинного запроса. Проверено, что Client, Agent, Agent MSI и API используют 4.5.8. `clap` и `clap_builder` остались на 4.5.53. |
| Flutter | 31 тест корпоративных разделов и 54 проверки подключений, рабочих пространств и транспорта прошли. 18 проверок пропущены без дополнительных OpenSSH/SFTP-фикстур. |
| Agent и терминал | Прошли проверочная компиляция Agent под Windows x64, 23 проверки границ операций Agent и отдельная проверка частичных полей процесса. Rust-модуль helper проверен для Windows x64, два изолированных теста протокола прошли. |
| MSI и шаблоны | Прошли шесть проверок на одноразовых MSI, проверка Compose с PEM и без него, проверка Cargo metadata и синтаксиса Bash и PowerShell. |

Реальный запуск Windows Client и терминала, Kerberos, SMB и применение GPO на подготовленном сервере остаются в практической приёмке.

## Единый чек-лист пилота

- [ ] Сверить SHA кандидата, версию Client, версию Agent, OpenAPI 4.5.8 и наличие миграции 026.
- [ ] Проверить прежние регистрацию и YES Desk ID, вход AD + TOTP, отдельно связь Agent, дату инвентаризации и статус допуска станции.
- [ ] Запустить CMD и PowerShell по отдельности и вместе в Console, RDP и на экране блокировки. Проверить `whoami`, UTF-8, изменение размера, отсутствие окна у сотрудника и завершение дочерних процессов после закрытия или отзыва. [Диагностика терминала](YESDESK-4.5.7-TERMINAL-DIAGNOSTICS.md)
- [ ] Проверить процессы, службы, питание, диски, журналы, сеть, печать, уведомления и завершение сеансов. Повторить основные сценарии SSH, SFTP и Windows RDP. [Матрица регрессии 4.5.7](YESDESK-4.5.7-ACCEPTANCE.md)
- [ ] Сверить Compose, папки, ACL и UNC. Проверить GPO, OU, группу, чтение SMB из машинного контекста и отсутствие записи по SMB.
- [ ] Пройти сценарии доверенного и неподписанного MSI, недоверенной цепочки, повреждённой подписи, архитектуры, SHA-256, независимого и пилотного утверждения. Сверить назначение и удаление через GPSI и полный аудит.
- [ ] Проверить истечение допуска Kerberos при сохранённой инвентаризации, восстановление после штатной синхронизации времени и истечения билетов. [Сценарии 4.5.8](YESDESK-4.5.8-WORKSTATIONS.md)
- [ ] Репетировать откат на копии инфраструктуры, сверить сохранение конфигурации, базы, каталогов и регистрации.
