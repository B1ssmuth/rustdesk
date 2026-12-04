# YES Desk Management

Management проверяет доступ корпоративных администраторов через LDAPS, хранит их профили и журнал аудита в PostgreSQL, принимает отчёты Windows-агента и обслуживает действующие допуски к корпоративным сеансам. Регистрация управляемых компьютеров использует Kerberos. Обычные подключения по YES Desk ID используют существующие службы клиента, HBBS и HBBR.

Действующий вариант развёртывания использует `compose.yaml` вместе с `compose.lite.yaml`. Используйте [инструкцию обновления и отката 4.4.1](../docs/YESDESK-4.4.1-DEPLOYMENT.md), [план очистки](../docs/YESDESK-SERVER-CLEANUP.md) и [инструкцию по переходу с 4.3](../docs/YESDESK-4.4-LITE-DEPLOYMENT.md) для старых инсталляций.

Для тестов используйте отдельную PostgreSQL с базой `yesdesk_enterprise_test`. Передайте DSN через файл `YESDESK_DATABASE_URL_FILE`, установите зависимости из `management/requirements.txt` и `httpx`, затем запустите `YESDESK_INTEGRATION=1 python -m unittest discover -s enterprise/management -v` из корня репозитория.
