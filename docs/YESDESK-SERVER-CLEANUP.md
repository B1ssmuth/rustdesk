# Инвентаризация и очистка Ubuntu-сервера YES Desk

Инвентаризацию выполняет администратор на хосте развёртывания. Сохраните перечень работающих сервисов, зависимостей и откатных объектов вместе с [проверенной резервной копией](YESDESK-4.4.1-DEPLOYMENT.md#резервная-копия). Сначала проведите инвентаризацию и согласуйте конкретные объекты. Затем выполните отдельные команды очистки с повторной проверкой каждого объекта.

## 1. Инвентаризация

Работайте из каталога `enterprise`. Подставьте текущий набор Compose-файлов, `--env-file` и имя проекта, если они используются.

```bash
stack=(docker compose -f compose.yaml -f compose.lite.yaml -f compose.4.4.1-image.yaml)
docker compose ls --all
"${stack[@]}" config --services
"${stack[@]}" config --images
"${stack[@]}" ps --all
docker ps --all --no-trunc --format 'table {{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
docker image ls --all --digests --no-trunc
docker network ls
docker volume ls
systemctl list-unit-files 'yesdesk*' 'nginx*' 'docker*'
systemctl list-timers --all | rg 'yesdesk|certbot'
```

Сопоставьте активные Compose-проекты с сетями, томами, сервисами и образами. Выводите только нужные поля `docker inspect`, поскольку полный вывод может содержать значения переменных окружения.

```bash
container_id='ПОДСТАВЬТЕ_ПОЛНЫЙ_ID'
network_id='ПОДСТАВЬТЕ_ПОЛНЫЙ_ID'
image_ref='ПОДСТАВЬТЕ_ТЕГ_ОБРАЗА'
deployment_dir='/путь/к/yesdesk'

docker container inspect --format '{{.Id}} {{.Name}} image={{.Image}} compose={{index .Config.Labels "com.docker.compose.project"}} {{range .Mounts}}{{.Type}}:{{.Source}} -> {{.Destination}}; {{end}}' "$container_id"
docker network inspect --format '{{.Id}} {{.Name}} {{range .Containers}}{{.Name}} {{end}}' "$network_id"
docker ps --all --filter "ancestor=$image_ref" --format '{{.ID}} {{.Names}}'
find "$deployment_dir" -maxdepth 3 -type f \( -name '*.old' -o -name '*.bak' -o -name '*.tmp' -o -name 'compose*.yaml' -o -iname '*diagnos*' \) -print
```

| Кандидат | Что подтвердить перед согласованием |
| --- | --- |
| Старый Management-контейнер | Остановлен. Его полный ID отсутствует в текущем стеке. Он не нужен для отката. |
| Старый Docker-образ | Тег и полный ID известны. Нет ссылающихся контейнеров, включая остановленные. Образ отсутствует в действующих Compose-файлах, настройках `AD_SYNC_IMAGE` и перечне откатных образов. |
| Брокер регистрации и пилотные конфигурации | Установлены реальные имена сервисов, upstream Nginx и маршруты. Логи за период, охватывающий включение ранее выключенных ПК, подтверждают, что прежним маршрутом больше не пользуются. |
| Старая сеть Docker | Нет подключённых контейнеров. Сеть не указана в действующих проектах, конфигурации AD sync и монтированиях внешних проектов. |
| Старые файлы и диагностические скрипты | Точные пути и зависимости проверены по unit-файлам systemd, cron, конфигурации Nginx, Compose и монтированиям. Для файлов подготовлен карантин. |

В защищённый перечень внесите HBBS/HBBR и их ключи, Management API, PostgreSQL и его том, Nginx, сертификаты и их ключи, AD/LDAPS, Kerberos и keytab, актуальные сети, секреты и резервные копии. Том PostgreSQL или общую сеть не выбирайте независимо от возраста объекта.

### Что проверить у брокера

Старые развёртывания могли обслуживать пилотную регистрацию отдельным сервисом или маршрутами `/v2/agents/auto-enroll` и `/v2/agents/enroll`. Проверьте конфигурацию Nginx и существующие журналы по маршруту и коду ответа. Не выводите токены и тела запросов. Kerberos-регистрация действующих машин использует `POST /v2/agents/managed-enroll`. Сохраняйте маршруты инвентаризации, корпоративной привязки и разрешений, включая `identity`, `redeem` и `status`.

Для отдельного устаревшего systemd-сервиса сначала проверьте его имя, путь и обратные зависимости. При наличии обращений оставьте его в работе до миграции клиентов. Для Nginx сначала подготовьте изменение конкретного устаревшего маршрута. Сверьте diff, выполните `sudo nginx -t`, примените конфигурацию и проверьте действующие маршруты. После контрольного периода можно рассматривать остановленный контейнер для удаления.

```bash
unit='ПОДСТАВЬТЕ_ИМЯ_ПИЛОТНОГО_СЕРВИСА.service'
systemctl show "$unit" -p Id -p ActiveState -p UnitFileState -p FragmentPath -p DropInPaths
systemctl list-dependencies --reverse "$unit"
```

## 2. Очистка после согласования

Запускайте каждый блок отдельно после инвентаризации. Введите точный полный ID или заранее согласованный путь. Функция показывает действие и принимает только повторный ввод того же значения.

```bash
confirm_object() {
  local expected=$1 reply
  printf 'Для подтверждения введите %s: ' "$expected"
  read -r reply && [[ "$reply" == "$expected" ]]
}
```

### Отдельная устаревшая служба брокера

Применяйте этот блок к отдельному пилотному сервису после проверки прекращения обращений, обратных зависимостей и маршрутов Nginx. Management API и синхронизатор AD остаются в работе.

```bash
unit='ПОДСТАВЬТЕ_СОГЛАСОВАННУЮ_ПИЛОТНУЮ_СЛУЖБУ.service'
fragment="$(systemctl show "$unit" -p FragmentPath --value)" &&
[[ -n "$fragment" ]] &&
systemctl show "$unit" -p Id -p ActiveState -p UnitFileState -p FragmentPath &&
systemctl list-dependencies --reverse "$unit" &&
printf 'Действие: sudo systemctl disable --now %q\n' "$unit" &&
confirm_object "$unit" &&
[[ "$(systemctl show "$unit" -p FragmentPath --value)" == "$fragment" ]] &&
sudo systemctl disable --now "$unit"
```

Сохраните unit-файл и его drop-in в резервной копии. Если их убирают, переместите согласованные файлы в карантин по процедуре ниже, затем выполните `sudo systemctl daemon-reload` и проверьте активные сервисы.

### Остановленный контейнер

```bash
container_id='ПОДСТАВЬТЕ_СОГЛАСОВАННЫЙ_ПОЛНЫЙ_ID'
docker container inspect --format '{{.Id}} {{.Name}} {{.State.Status}} {{.Image}} {{index .Config.Labels "com.docker.compose.project"}}' "$container_id" &&
"${stack[@]}" ps --all &&
[[ "$(docker container inspect --format '{{.Id}}:{{.State.Status}}' "$container_id")" == "$container_id:exited" ]] &&
stack_ids="$("${stack[@]}" ps --all --no-trunc --quiet)" &&
! grep -Fxq -- "$container_id" <<< "$stack_ids" &&
printf 'Действие: docker container rm %q\n' "$container_id" &&
confirm_object "$container_id" &&
[[ "$(docker container inspect --format '{{.Id}}:{{.State.Status}}' "$container_id")" == "$container_id:exited" ]] &&
stack_ids="$("${stack[@]}" ps --all --no-trunc --quiet)" &&
! grep -Fxq -- "$container_id" <<< "$stack_ids" &&
docker container rm "$container_id"
```

### Неиспользуемый тег Docker-образа

```bash
image_ref='ПОДСТАВЬТЕ_СОГЛАСОВАННЫЙ_ТЕГ'
image_id='sha256:ПОДСТАВЬТЕ_СОГЛАСОВАННЫЙ_ID'
docker image inspect --format '{{.Id}} {{join .RepoTags ", "}}' "$image_ref" &&
docker ps --all --filter "ancestor=$image_id" --format '{{.ID}} {{.Names}}' &&
[[ "$(docker image inspect --format '{{.Id}}' "$image_ref")" == "$image_id" ]] &&
image_users="$(docker ps --all --quiet --filter "ancestor=$image_id")" &&
[[ -z "$image_users" ]] &&
printf 'Действие: docker image rm %q\n' "$image_ref" &&
confirm_object "$image_ref" &&
[[ "$(docker image inspect --format '{{.Id}}' "$image_ref")" == "$image_id" ]] &&
image_users="$(docker ps --all --quiet --filter "ancestor=$image_id")" &&
[[ -z "$image_users" ]] &&
docker image rm "$image_ref"
```

### Неиспользуемая Docker-сеть

```bash
network_id='ПОДСТАВЬТЕ_СОГЛАСОВАННЫЙ_ПОЛНЫЙ_ID'
docker network inspect --format '{{.Id}} {{.Name}} подключено={{len .Containers}}' "$network_id" &&
[[ "$(docker network inspect --format '{{.Id}}:{{len .Containers}}' "$network_id")" == "$network_id:0" ]] &&
printf 'Действие: docker network rm %q\n' "$network_id" &&
confirm_object "$network_id" &&
[[ "$(docker network inspect --format '{{.Id}}:{{len .Containers}}' "$network_id")" == "$network_id:0" ]] &&
docker network rm "$network_id"
```

### Карантин конфигурации или файла

Заранее создайте закрытый каталог карантина. В журнале изменения сохраните исходный путь, владельца, режим и checksum для обычных файлов. Ссылки Nginx проверяйте отдельно с учётом их целевого файла.

```bash
candidate='/точный/согласованный/путь'
quarantine='/защищённый/карантин'
ls -ld -- "$candidate" "$quarantine" &&
[[ -f "$candidate" && ! -L "$candidate" && -d "$quarantine" ]] &&
before="$(stat -c '%d:%i:%s:%y:%a:%u:%g' -- "$candidate")" &&
printf 'Действие: mv -i -- %q %q\n' "$candidate" "$quarantine/" &&
confirm_object "$candidate" &&
[[ "$(stat -c '%d:%i:%s:%y:%a:%u:%g' -- "$candidate")" == "$before" ]] &&
mv -i -- "$candidate" "$quarantine/"
```

Храните карантин до конца срока отката. Его окончательное удаление оформляйте отдельно, с просмотром содержимого и подтверждением. При нарушении работы восстановите файл из карантина или из резервной копии и примените сохранённую конфигурацию.

## 3. Проверка после каждого этапа

Сравните `docker compose ps`, сети и логи с исходным перечнем. Проверьте статус PostgreSQL, `/health/ready` локально и через HTTPS, HBBS/HBBR, отметку синхронизации AD, Kerberos-регистрацию пилотного агента и heartbeat. Администратор проверяет обычное подключение по ID и корпоративное подключение после каждого этапа, затронувшего маршруты или сервисы.
