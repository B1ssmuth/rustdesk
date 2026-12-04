# YES Desk 4.4.1

YES Desk — рабочее место ИТ-поддержки для Windows x64 на базе RustDesk. В приложении доступны подключения по ID, корпоративный каталог компьютеров, SSH-терминал, файловый браузер SFTP и запуск Windows RDP.

Обычное подключение по ID с подтверждением на удалённом ПК не требует корпоративной учётной записи. Для корпоративной работы войдите с учётной записью Active Directory из группы `YESDesk-IT-Admins` и персональным TOTP.

## Установка и сопровождение

- [Сборки Windows x64 и образ Management](https://github.com/B1ssmuth/rustdesk/actions/workflows/flutter-ci.yml)
- [Установка, обновление, резервное копирование и откат](docs/YESDESK-4.4.1-DEPLOYMENT.md)
- [Инвентаризация и очистка сервера](docs/YESDESK-SERVER-CLEANUP.md)
- [Изменения и приёмка версии 4.4.1](docs/YESDESK-4.4.1-CHANGES.md)
- [Сборка из исходников на Windows](docs/YESDESK-WINDOWS-LOCAL-BUILD.md)
- [Инвентаризация веток и черновиков PR](docs/YESDESK-GITHUB-ARCHIVE.md)

В разделе **Artifacts** выбранного запуска находятся установщики клиента и агента, образ Management и контрольные суммы SHA-256. Агент нужен на управляемых компьютерах. На рабочем месте администратора достаточно клиента.

## Авторы и лицензия

Разработчик YES Desk — Богданов Илья, YES iTech. © 2026 YES iTech.

YES Desk распространяется по GNU AGPL v3.0. Авторы исходного RustDesk — Purslane Ltd. и участники проекта. Лицензии компонентов доступны в приложении в разделе **Настройки → О программе → Лицензии открытого ПО**. [Текст лицензии](LICENCE) · [Исходный RustDesk](https://github.com/rustdesk/rustdesk)
