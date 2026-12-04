# Развёртывание YES Desk 4.4.1

Инструкция рассчитана на работающую установку 4.4 Lite. Для установки с нуля сначала подготовьте PostgreSQL, HTTPS и Nginx, подключите рабочие HBBS/HBBR, настройте сервисные учётные записи, доступ по LDAPS и Kerberos по разделу «Подготовка» [инструкции 4.4 Lite](YESDESK-4.4-LITE-DEPLOYMENT.md). Используйте отдельную Windows VM для первой проверки.

## Перед обновлением

Работайте из каталога `enterprise` действующего развёртывания. Примеры используют внутреннюю службу PostgreSQL `db` с базой и пользователем `yesdesk`. Для внешней БД используйте тот же DSN и принятый порядок резервного копирования. Скопируйте действующие `--env-file`, `--project-name` и дополнительные `-f` в массив `old_stack`. Остальные команды запускайте в той же сессии Bash.

```bash
set -euo pipefail
umask 077
old_stack=(docker compose -f compose.yaml -f compose.lite.yaml)
"${old_stack[@]}" ps --all
"${old_stack[@]}" config --services
"${old_stack[@]}" config --images
"${old_stack[@]}" exec -T db psql -X -v ON_ERROR_STOP=1 -U yesdesk -d yesdesk \
  -c "SELECT name, installed_at FROM schema_migrations ORDER BY name"
"${old_stack[@]}" exec -T db psql -X -v ON_ERROR_STOP=1 -U yesdesk -d yesdesk \
  -c "SELECT count(*) AS audit_entries FROM audit" \
  -c "SELECT count(*) AS windows_sessions FROM windows_sessions"
systemctl list-timers --all yesdesk-ad-sync.timer
```

В действующем 4.4 Lite должна быть миграция `015_managed_workstation_leases.sql`. Если её нет, уточните версию сервера и сначала проверьте переход на копии базы. Мигратор 4.4.1 применяет все отсутствующие файлы по порядку, среди них могут быть миграции предыдущих версий с другим эксплуатационным эффектом. Согласуйте окно обслуживания. Сервис HBBS/HBBR и хранилище PostgreSQL продолжают работать.

## Резервная копия

Выберите каталог резервного копирования, доступный оператору для записи и защищённый от других пользователей. До остановки API сохраните его точный образ. На время дампа остановите API и действующий триггер синхронизации, дождитесь завершения активного импорта AD. При системном таймере используйте его имя из предыдущего шага. Если синхронизацию запускает cron или внешний планировщик, приостановите именно этот запуск.

```bash
backup_root=/var/backups/yesdesk
install -d -m 700 "$backup_root"
backup="$(mktemp -d "$backup_root/rollback-XXXXXXXX")"
api_container="$("${old_stack[@]}" ps -q api)"
test -n "$api_container"
api_image="$(docker inspect --format '{{.Image}}' "$api_container")"
rollback_image="yesdesk-management:rollback-${backup##*-}"
docker image tag "$api_image" "$rollback_image"
docker image save "$rollback_image" > "$backup/management-image.tar"
"${old_stack[@]}" images > "$backup/images.txt"
printf '%s\n' "$rollback_image" > "$backup/rollback-image.txt"

# Если используется штатный systemd timer.
sudo systemctl stop yesdesk-ad-sync.timer
systemctl is-active yesdesk-ad-sync.service || true
# Продолжите после завершения текущего запуска синхронизации.

"${old_stack[@]}" stop api
"${old_stack[@]}" exec -T db pg_dump -U yesdesk -d yesdesk -Fc > "$backup/yesdesk.dump"
test -s "$backup/yesdesk.dump"
"${old_stack[@]}" exec -T db pg_restore --list < "$backup/yesdesk.dump" > "$backup/dump.contents"
(cd "$backup" && sha256sum yesdesk.dump management-image.tar > SHA256SUMS && sha256sum -c SHA256SUMS)
```

Скопируйте действующие Compose-файлы, эксплуатационные переменные, Nginx-конфигурацию, сертификаты и их ключи, настройки и ключи HBBS/HBBR, секреты PostgreSQL, MFA и подписи разрешений, AD CA, bind credential, keytab, настройки Kerberos и службы синхронизации. Сохраните два прежних MSI. Храните копию с ограниченным доступом и шифрованием. Проверку восстановления дампа проведите на отдельной PostgreSQL. У внешней БД или внешнего хранилища сертификатов проверьте собственную резервную копию.

## Обновление Management

1. Скачайте пакеты из запуска для одного коммита. Распакуйте архив Management и выполните `sha256sum -c SHA256SUMS.txt`. Для MSI сравните `Get-FileHash -Algorithm SHA256` с суммами в архивах GitHub. Издатель в свойствах MSI — YES iTech. Для массового развёртывания используйте принятую у вас подпись пакетов.
2. Загрузите образ `docker load -i yesdesk-management-4.4.1-linux-amd64.tar.gz`. Сохраните проверенную конфигурацию 4.4 Lite и добавьте последний Compose override с образом для обоих сервисов. Используйте `compose.lite.yaml` из версии 4.4.1 или добавьте переменную `YESDESK_AD_ONLY` в окружение API в своём override. Сохраните `YESDESK_MANAGED_ACCESS=domain`, `YESDESK_WINDOWS_AGENTS=1`, существующее имя проекта, тома, сети, порты и монтирования секретов. Начните с `YESDESK_AD_ONLY=0`.

```yaml
# compose.4.4.1-image.yaml
services:
  migrate:
    image: yesdesk-management:4.4.1
    pull_policy: never
  api:
    image: yesdesk-management:4.4.1
    pull_policy: never
    environment:
      YESDESK_AD_ONLY: ${YESDESK_AD_ONLY:-0}
```

3. Если Nginx использует список разрешённых путей, добавьте `POST /v2/devices/<uuid>/session-grants/identity` с действующим префиксом Management рядом с `redeem` и `status`. Сохраните ограничения сети и размера запроса. Для изменённой конфигурации примените `sudo nginx -t && sudo systemctl reload nginx`.
4. При остановленном старом API проверьте образы и выполните миграции. Служба `migrate` запускает `python migrate.py` из нового образа. Мигратор использует транзакцию и блокировку PostgreSQL и записывает успешно применённые файлы в `schema_migrations`. Повторный запуск пропускает применённые миграции.

```bash
stack=("${old_stack[@]}" -f compose.4.4.1-image.yaml)
export YESDESK_AD_ONLY=0
"${stack[@]}" config --images
docker image inspect yesdesk-management:4.4.1 --format '{{.Id}} {{.Os}}/{{.Architecture}}'
"${stack[@]}" run --rm --no-deps migrate
"${stack[@]}" exec -T db psql -X -v ON_ERROR_STOP=1 -U yesdesk -d yesdesk \
  -c "SELECT name, installed_at FROM schema_migrations WHERE name = '016_operator_identity_and_sessions.sql'"
test "$("${stack[@]}" exec -T db psql -X -At -U yesdesk -d yesdesk \
  -c "SELECT count(*) FROM schema_migrations WHERE name = '016_operator_identity_and_sessions.sql'")" = 1
"${stack[@]}" up -d --no-deps --no-build --force-recreate api
"${stack[@]}" ps api
curl --fail --show-error --silent "http://127.0.0.1:${YESDESK_HTTP_PORT:-18083}/health/ready"
```

Миграция 016 добавляет поля логина и личности в аудите, признак достоверной инвентаризации, поля времени сеанса Windows и индекс. Записи истории она сохраняет. При ошибке миграции сохраните вывод, проверьте текущее состояние через `schema_migrations` и выполните откат из последнего раздела. Запускайте новый API после успешной миграции.

5. Проверьте `/health/ready` также через действующий HTTPS URL Management. Если синхронизатор задаёт образ отдельной настройкой `AD_SYNC_IMAGE`, обновите её на `yesdesk-management:4.4.1`, оставив существующие сети, CA и источник правил OU. Проверьте `AD_SYNC_SCRIPT`, который монтируется в контейнер отдельно. При штатном таймере выполните `sudo systemctl start yesdesk-ad-sync.service`, проверьте журнал и верните прежнее расписание командой `sudo systemctl start yesdesk-ad-sync.timer`. Проверьте успешную отметку синхронизации, регистрацию пилотного агента по Kerberos под прежним ID, вход через AD и сохранность аудита до отключения локального входа.

## Установка Windows x64

Задайте через действующую GPO строку `ManagementUrl` в 64-битном разделе `HKLM\SOFTWARE\YES Apart\YES Desk\Enterprise`, если такой адрес ещё не настроен. Сохраните прежние сетевые параметры клиента, ID и состояние агента. Имя прежнего раздела реестра остаётся эксплуатационным идентификатором.

На управляемый ПК сначала установите клиент, затем агент. На ПК администратора установите клиент. Команды для повышения прав и журналы MSI применяются по стандартам вашей инфраструктуры.

```powershell
msiexec.exe /i ".\YES_Desk-4.4.1-x86_64.msi" /L*v ".\yesdesk-client-install.log"
msiexec.exe /i ".\YESDesk-Agent-x64.msi" /L*v ".\yesdesk-agent-install.log"
```

Если на ПК установлен прежний объединённый пилотный MSI, проверьте [порядок перехода на раздельные пакеты](YESDESK-WINDOWS-INSTALLATION.md). Пакет агента ведёт службу `YESDeskAgent`. Пакет клиента ведёт службу `YES Desk`. Для установки движка на доменные ПК используйте принятую процедуру GPO и текущие параметры соединения с HBBS/HBBR.

## Переключение сервера на AD

1. В Active Directory убедитесь, что `YESDesk-IT-Admins` — группа безопасности и в ней состоят нужные сотрудники. Проверьте на двух разных администраторах первый вход с настройкой индивидуального TOTP, повторный вход, правильность ФИО и логина, аудит и корпоративное подключение. Проверьте отказ для пользователя вне группы.
2. Задайте `YESDESK_AD_ONLY=1` в действующем источнике переменных Compose. В той же сессии Bash выполните `export YESDESK_AD_ONLY=1`, поскольку значение из оболочки имеет приоритет над env-файлом. Затем пересоздайте только API командой `"${stack[@]}" up -d --no-deps --no-build --force-recreate api`. Повторите вход с AD и убедитесь, что локальные запросы входа и ручного управления пользователями возвращают HTTP 410, а старые токены локальных учётных записей не проходят авторизацию. Старые профили, предпочтения и журнал остаются в БД. Старая AD-сессия без записанного логина требует нового входа.
3. Проверьте обычное подключение по ID без корпоративного входа. Зафиксируйте результаты Windows-приёмки. Для восстановления TOTP администратор сервера может интерактивно выполнить `docker compose exec api python local_auth.py reset-ad-mfa <логин-AD>` с теми же файлами Compose. Следующий вход потребует заново настроить TOTP.

## Откат

### Переход на AD ещё проходит проверку

Если сбой вызван только переключением режима авторизации, согласуйте временный возврат локальной авторизации. Установите `YESDESK_AD_ONLY=0` в действующем источнике переменных и в текущей оболочке через `export YESDESK_AD_ONLY=0`. Пересоздайте API командой `"${stack[@]}" up -d --no-deps --no-build --force-recreate api`. Проверьте доступ и аудит. Старые локальные учётные записи смогут снова входить со своими учётными данными.

### Возврат Windows-пакетов и Management

1. Остановите массовое обновление Windows. Верните предыдущего агента на обновлённых компьютерах до отката Management. В 4.4.1 агент отправляет дополнительные поля инвентаризации, которые прежний API может отклонять. Для отката клиента удалите более новый MSI штатным способом и установите сохранённый. Сохраните действующие пользовательские профили, профиль службы, ID и защищённый каталог агента.
2. Остановите новый API и приостановите синхронизацию AD. Проверьте копию командой `(cd "$backup" && sha256sum -c SHA256SUMS)`. Загрузите `docker load -i "$backup/management-image.tar"`. В отдельном rollback override задайте `image` из `rollback-image.txt` и `pull_policy: never` для `api` и `migrate`. Добавьте этот override к сохранённому набору Compose 4.4 Lite. Верните сохранённые настройки Nginx, таймера и `AD_SYNC_IMAGE`, если меняли их.
3. Если прежний API и сценарии записи проверены с добавочными полями миграции 016 на копии базы, запустите старый API с текущей БД с помощью `up -d --no-deps --no-build --force-recreate api` в rollback-конфигурации. Это сохраняет записи аудита, полученные после обновления. Удалять миграцию 016 вручную не требуется.
4. Если совместимость старого API с текущей БД не подтверждена, сначала сохраните отдельный дамп текущей БД. Восстановите предрелизный дамп в отдельную базу. Пример для встроенного PostgreSQL и свободного имени `yesdesk_rollback_441`:

```bash
"${old_stack[@]}" exec -T db pg_dump -U yesdesk -d yesdesk -Fc > "$backup/yesdesk-before-return.dump"
"${old_stack[@]}" exec -T db createdb -U yesdesk yesdesk_rollback_441
"${old_stack[@]}" exec -T db pg_restore \
  --exit-on-error --single-transaction -U yesdesk -d yesdesk_rollback_441 < "$backup/yesdesk.dump"
"${old_stack[@]}" exec -T db psql -X -v ON_ERROR_STOP=1 -U yesdesk -d yesdesk_rollback_441 \
  -c "SELECT name FROM schema_migrations ORDER BY name" \
  -c "SELECT count(*) AS audit_entries FROM audit"
```

5. Сверьте права, историю и настройки восстановленной базы. В rollback-конфигурации обновите файл DSN для Management и синхронизатора, затем запустите прежний API без запуска миграций. Возобновите импорт AD после проверки `/health/ready` и HTTPS. Записи между исходным дампом и откатом останутся в сохранённой текущей БД и дополнительном дампе. Проверьте прежние ID, heartbeat, обычное и корпоративное подключения.
