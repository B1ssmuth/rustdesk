# Обслуживание и резервное копирование

До обновления сделайте согласованный снимок ВМ. Ограничьте доступ к каталогу копий и храните зашифрованную копию вне сервера. Для стандартного проекта с сервисом db и ролью yesdesk выполните в действующем контексте Compose

~~~bash
set -eu
umask 077
backup=$(mktemp -d "$HOME/yesdesk-backup.XXXXXXXX")
docker compose exec -T db pg_dump -Fc -U yesdesk -d yesdesk > "$backup/database.dump"
docker compose exec -T db pg_restore -l < "$backup/database.dump" > "$backup/contents.txt"
sha256sum "$backup/database.dump" > "$backup/database.sha256"
~~~

Сохраните правила создания ролей PostgreSQL, исходный Compose и overrides, env-файлы, ключи подписи и MFA, секреты, сертификаты, keytab, политики и состояние хранилища установщиков на тот же момент. На отдельном PostgreSQL той же основной версии с пустой базой проверьте восстановление. Переменная PGSERVICE должна указывать только на изолированный тестовый экземпляр с подготовленными ролями.

~~~bash
PGSERVICE=yesdesk_restore_test pg_restore --exit-on-error --single-transaction -d 'service=yesdesk_restore_test' "$backup/database.dump"
~~~

Сопоставьте количество устройств, последний аудит, миграции и хеши пакетов. Не подключайте к копии рабочие станции.

## Контроль роста

Сравнивайте ежедневно и после волн KSC размеры и оценки числа строк. Следите за свободным местом, WAL, autovacuum, очередями подключения, ошибками API, отставанием синхронизации и задержками выдачи заданий.

~~~sql
SELECT relname,n_live_tup,n_dead_tup,last_autovacuum,pg_size_pretty(pg_total_relation_size(relid)) AS size
FROM pg_stat_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 20;
SELECT state,count(*) FROM native_windows_jobs GROUP BY state;
SELECT count(*),max(received_at) FROM windows_monitoring;
~~~

Накопление аудита и истории ПО требует решения владельца о сроках хранения. Не удаляйте строки вручную. Не публикуйте дампы или результаты с персональными данными.
