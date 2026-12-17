# Действующая конфигурация

Новых обязательных параметров нет. Сохраняйте действующие имена, значения, UID/GID и пути **внутри** контейнера. Перечень ниже относится к корпоративному режиму. Перед переключением сверьте файлы окружения и все наложения Compose без публикации их содержимого.

| Переменные | Назначение |
|---|---|
| YESDESK_CONFIG | Файл окружения API в Compose. Не оставляйте тестовый файл по умолчанию |
| YESDESK_DATABASE_URL_FILE, YESDESK_MFA_KEY_FILE | Файлы DSN и действующего ключа MFA. Смена ключа может лишить доступа к существующим записям |
| YESDESK_MANAGED_ACCESS, YESDESK_AD_ONLY, YESDESK_WINDOWS_AGENTS | Сохранить domain, действующий режим AD и включённые агенты |
| YESDESK_AD_HOST, YESDESK_AD_PORT, YESDESK_AD_BASE, YESDESK_AD_BIND | DNS-имя контроллера с корректным сертификатом, порт LDAPS (обычно 636), корень домена, учётная запись чтения |
| YESDESK_AD_CA_FILE, YESDESK_AD_PASSWORD_FILE, YESDESK_AD_HOTEL_RULES_FILE | Доверенный CA, файл пароля, используемые правила каталога |
| YESDESK_AD_WORKSTATION_GROUP, YESDESK_AD_DEPLOYMENT_GROUP, YESDESK_AD_SERVER_GROUP | [Три роли](AD-ROLES.md) |
| YESDESK_MACHINE_KEYTAB, YESDESK_CORPORATE_SIGNING_KEY_FILE | Kerberos и подпись корпоративных допусков |
| YESDESK_DIRECTORY_MAX_AGE | Допустимый возраст каталога в секундах, по умолчанию 1800 |
| YESDESK_AGENT_POWER_ENABLED, YESDESK_WINDOWS_SERVICE_NAMES | Разрешение питания при 1 и действующая политика служб |
| YESDESK_WINDOWS_DNS_SUFFIXES, YESDESK_WINDOWS_PING_NETWORKS | Разрешённые суффиксы и сети |
| YESDESK_SOFTWARE_STORAGE | Абсолютный путь с постоянным подкаталогом private, доступным UID 65532 |
| YESDESK_MAINTENANCE_SIGNING_KEY_FILE | Закрытый ключ обслуживания. Публичная часть должна соответствовать Agent MSI |

Не включайте YESDESK_ENV=test, скрытый Beta или старую аутентификацию при переходе. Не добавляйте GPSI. Не удаляйте старые файлы политик без проверки ссылок.
