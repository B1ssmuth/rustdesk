# Переход на ревизию 4.5.8 с миграцией 032

Команды выполняет владелец в окно обслуживания. Сначала пройдите их на копии инфраструктуры. Подготовьте [проверенные сборки](BUILD.md), [конфигурацию](CONFIGURATION.md), снимок ВМ и [резервную копию](MAINTENANCE.md). Сохраните исходные файлы Compose, переменные, образ и его digest, команду запуска, сеть AD Sync, алиасы, UID, публикацию портов, корневые сертификаты, keytab, секреты и постоянные тома. Приостановите выдачу новых операций и дождитесь завершения установок.

## Существующий Docker Compose

Команды Bash для проекта с сервисами api, migrate и db из enterprise/compose.yaml. В каталоге действующего проекта установите COMPOSE_PROJECT_NAME и COMPOSE_FILE точно как при исходном запуске. Для Linux COMPOSE_FILE содержит абсолютные пути основного файла и **всех** текущих наложений через двоеточие. Воспроизведите исходный env-file и YESDESK_CONFIG. Изменение имени проекта может создать пустой том. Проверьте, что ps показывает ваши действующие контейнеры. Новый образ уже должен быть доступен Docker на сервере.

~~~bash
set -eu
: "${COMPOSE_PROJECT_NAME:?}" "${COMPOSE_FILE:?}" "${YESDESK_CONFIG:?}"
docker compose config -q
docker compose ps
old_id=$(docker compose ps -q api)
test -n "$old_id" && test -n "$(docker compose ps -q db)"
old_image=$(docker inspect -f '{{.Image}}' "$old_id")
previous="yesdesk-management:before-032-$(date -u +%Y%m%d%H%M%S)"
docker tag "$old_image" "$previous"
new_image='yesdesk-management:4.5.8-<короткий SHA из BUILD>'
docker image inspect "$new_image" --format '{{.Id}}'
umask 077
state=$(mktemp -d "$HOME/yesdesk-032.XXXXXXXX")
printf 'services:\n  api:\n    image: "%s"\n  migrate:\n    image: "%s"\n' "$new_image" "$new_image" > "$state/update.yaml"
printf 'services:\n  api:\n    image: "%s"\n  migrate:\n    image: "%s"\n' "$previous" "$previous" > "$state/rollback.yaml"
printf '%s\n' "$state"
COMPOSE_FILE="$COMPOSE_FILE:$state/update.yaml" docker compose config --images
~~~

Проверьте итоговые имена образов. После резервирования остановите API и временно приостановите плановые задания AD Sync. Транзакционная миграция создаёт индекс и способна задержать запись. На большой таблице предварительно замерьте длительность на копии. Не прерывайте миграцию перезапуском контейнера.

~~~bash
docker compose stop api
COMPOSE_FILE="$COMPOSE_FILE:$state/update.yaml" docker compose run --rm --no-deps --pull never migrate
docker compose exec -T db psql -U yesdesk -d yesdesk -Atc "SELECT name, to_regclass('native_windows_jobs_device_expiry') FROM schema_migrations WHERE name='032_native_job_device_expiry.sql'"
COMPOSE_FILE="$COMPOSE_FILE:$state/update.yaml" docker compose up -d --no-deps --no-build --pull never api
curl -fsS "http://127.0.0.1:${YESDESK_HTTP_PORT:-18083}/health/live"
curl -fsS "http://127.0.0.1:${YESDESK_HTTP_PORT:-18083}/health/ready"
curl -fsS 'https://<внешнее имя API>/health/ready'
~~~

SQL должен вернуть одну запись с именем индекса. Дождитесь готовности API. Проверьте время последней синхронизации, возобновите AD Sync с прежними параметрами, выполните вход AD + MFA и проверьте состояние пилотного Agent. Если AD Sync запускается из отдельной копии образа Management, сохраните его команду и расписание, обновите ссылку на образ. Код синхронизации не менялся. Закрепите выбранный override в действующей конфигурации последующих запусков. Обновляйте [Windows через KSC](KSC-DEPLOYMENT.md) после проверки API.

## Откат Compose

Подставьте сохранённый путь state и исходный список COMPOSE_FILE без update.yaml. Остановите выдачу заданий, дождитесь активных операций.

~~~bash
COMPOSE_FILE="$COMPOSE_FILE:$state/rollback.yaml" docker compose up -d --force-recreate --no-deps --no-build --pull never api
curl -fsS "http://127.0.0.1:${YESDESK_HTTP_PORT:-18083}/health/ready"
~~~

Возвратите прежние ссылки AD Sync и проверенные Windows-пакеты. Проверьте внешний адрес, роли, ID и регистрацию. Индекс 032 совместим с исходной версией. Оставьте его и строку schema_migrations. Не откатывайте БД поверх новых операций. Восстановление из бэкапа требуется отдельно при повреждении данных.

## Если контейнер создан через docker run

Не переходите на Compose в ходе обновления. Используйте [действующий порядок замены отдельного контейнера](../YESDESK-4.5.8-DEMONSTRATION.md), применив также 032. Остановите прежний API и сохраните контейнер под резервным именем. Для миграции используйте сеть БД и тот же защищённый файл DSN. Перед запуском нового API проверьте отсутствие конфликтующих алиасов.

~~~bash
docker run --rm --network "$database_network" --env-file "$management_env_file" --volumes-from "$backup_management" --entrypoint python "$new_image" /srv/management/migrate.py
~~~

Повторите сохранённую команду создания со всеми прежними параметрами и новым образом. При откате остановите и переименуйте новый контейнер, верните старому исходное имя, восстановите сети и запустите его. Проверьте готовность и свежесть каталога.
