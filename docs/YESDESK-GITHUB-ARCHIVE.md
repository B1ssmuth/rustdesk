# Архив веток YES Desk

Рабочая основа выпуска — `c7d0ad1` из `feature/yesdesk-v440-lite`. Ветка `main` опубликована на этой истории. Перечисленные ветки — кандидаты на последующее удаление по согласованию. Рабочая ветка, черновики PR и история сохраняются.

| Ветка | Коммит | Архивный тег | Решение |
| --- | --- | --- | --- |
| `feature/yesdesk-2.0` | `a7db86ecb` | `archive/yesdesk-2.0` | Входит в рабочую основу |
| `feature/yesdesk-admin-pilot` | `cad7c5560` | `archive/yesdesk-admin-pilot` | Входит в рабочую основу |
| `feature/yesdesk-client-stability` | `ac879c93b` | `archive/yesdesk-client-stability` | Входит в рабочую основу |
| `feature/yesdesk-connections` | `3f49a70b8` | `archive/yesdesk-connections` | Входит в рабочую основу |
| `feature/yesdesk-corporate-access` | `d601acbdd` | `archive/yesdesk-corporate-access` | Входит в рабочую основу |
| `feature/yesdesk-corporate-remote` | `2e66a5594` | `archive/yesdesk-corporate-remote` | Входит в рабочую основу |
| `feature/yesdesk-enterprise-foundation` | `88686f248` | `archive/yesdesk-enterprise-foundation` | Входит в рабочую основу |
| `feature/yesdesk-enterprise-v4` | `5d2b5bd56` | `archive/yesdesk-enterprise-v4` | Входит в рабочую основу |
| `feature/yesdesk-enterprise-v41` | `bfbdefbe8` | `archive/yesdesk-enterprise-v41` | Входит в рабочую основу |
| `feature/yesdesk-enterprise-v411-ad-fix` | `1be5cf6e4` | `archive/yesdesk-enterprise-v411-ad-fix` | Входит в рабочую основу |
| `feature/yesdesk-identity` | `216cc2ba0` | `archive/yesdesk-identity` | Входит в рабочую основу |
| `feature/yesdesk-rdp` | `14d014c86` | `archive/yesdesk-rdp` | Входит в рабочую основу |
| `feature/yesdesk-remote-ui` | `feef92af3` | `archive/yesdesk-remote-ui` | Входит в рабочую основу |
| `feature/yesdesk-sftp` | `07b377ea1` | `archive/yesdesk-sftp` | Входит в рабочую основу |
| `feature/yesdesk-simple-enterprise` | `3ba71926c` | `archive/yesdesk-simple-enterprise` | Входит в рабочую основу |
| `feature/yesdesk-ssh` | `79ce6ff0d` | `archive/yesdesk-ssh` | Входит в рабочую основу |
| `feature/yesdesk-stability` | `99beff603` | `archive/yesdesk-stability` | Входит в рабочую основу |
| `feature/yesdesk-v42-directory-connect` | `c12de2865` | `archive/yesdesk-v42-directory-connect` | Входит в рабочую основу |
| `feature/yesdesk-v421-stability-ui` | `8daf40fa3` | `archive/yesdesk-v421-stability-ui` | Входит в рабочую основу |
| `feature/yesdesk-v422-auto-enrollment` | `b4bf8dca3` | `archive/yesdesk-v422-auto-enrollment` | Входит в рабочую основу |
| `feature/yesdesk-v423-ui-fixes` | `f82ebe860` | `archive/yesdesk-v423-ui-fixes` | Входит в рабочую основу |
| `feature/yesdesk-v430-unattended-access` | `50b0f4097` | `archive/yesdesk-v430-unattended-access` | Входит в рабочую основу |
| `feature/yesdesk-v440-finalization` | `dfbe3cff1` | `archive/yesdesk-v440-finalization` | Два уникальных коммита, сохранить отдельно |
| `master` | `67289830e` | `archive/master` | Входит в рабочую основу; на него опирается черновик #1 |

Дополнительно тег `archive/yesdesk-v440-lite-base` указывает на `c7d0ad1` и сохраняет инструкции прежнего этапа. Черновики [#1–#8](https://github.com/B1ssmuth/rustdesk/pulls?q=is%3Apr+is%3Aopen+draft%3Atrue) охватывают раннюю идентичность, стабильность, SSH, SFTP, интерфейс сеанса, RDP и каталог подключений. Все восемь коммитов HEAD входят в историю `c7d0ad1`. Закрытие черновиков и удаление их базовых веток согласуются отдельно.

В `v440-finalization` два уникальных коммита. `b5e74c1e` содержит альтернативное развёртывание регистрации и допусков. `dfbe3cff` добавляет отказ при отзыве политики рабочего стола. Они сохранены отдельным тегом. Ветка 4.4.1 использует путь Lite с исправлениями `16a7b8d8`, `333a7d33` и `c7d0ad1`; альтернативную ветку целиком не объединяли. Перед удалением кандидатов проверьте, где они используются в PR и какие варианты запускают внешние системы.

## Действия администратора в GitHub

1. Сверьте, что `main` указывает на проверенный кандидат 4.4.1 или содержит последующее изменение только документации. Откройте **Settings → General → Default branch**, выберите `main` и подтвердите замену. Проверьте, что при открытии репозитория доступны новый README и ссылки на рабочие инструкции. Кнопка доступна с правами администратора. Связанный API вернул HTTP 403, поэтому переключение оставлено владельцу.
2. Если в репозитории есть правила для `master`, перенесите необходимые требования в **Settings → Rules → Rulesets** или **Settings → Branches** на `main`. Проверьте требования к PR и обязательным проверкам на новом запуске. Для кандидата актуален workflow **YES Desk Windows x64 and Management**. Перенастройте внешние задачи, в которых зафиксирован `master` или URL прежней инструкции.
3. Разберите черновики [#1–#8](https://github.com/B1ssmuth/rustdesk/pulls?q=is%3Apr+is%3Aopen+draft%3Atrue) до удаления их исходных и базовых веток. Если работа уже полностью есть в `main`, закройте соответствующий черновик с указанием коммита и архивного тега. Перед изменением base у ещё нужного PR проверьте его новый diff и запросите повторное ревью.
4. На странице **Branches** удаляйте по одной только согласованные ветки из таблицы после проверки точного соответствия архивному тегу. Сначала выполните проверку ниже. Если SHA различаются, сохраните новые коммиты и обновите решение по этой ветке. Для `v440-finalization` сохраните отдельный тег, даже если ветка перестанет использоваться. Для `master` дождитесь смены ветки по умолчанию и проверьте ссылки из автоматизаций. Сохраните `main`, текущую `feature/yesdesk-v440-lite` и все теги `archive/*`.

```bash
branch='feature/yesdesk-v440-finalization'
archive_tag='archive/yesdesk-v440-finalization'
branch_sha="$(git ls-remote --heads origin "refs/heads/$branch" | cut -f1)"
archive_sha="$(git ls-remote --tags origin "refs/tags/$archive_tag" | cut -f1)"
printf 'Ветка %s %s\nТег %s %s\n' "$branch" "$branch_sha" "$archive_tag" "$archive_sha"
[[ -n "$branch_sha" && "$branch_sha" == "$archive_sha" ]]
```

Выбранные архивные теги лёгкие, поэтому сравниваются непосредственно их SHA. Для обычной ветки дополнительно проверьте, что её коммиты уже входят в `main`, либо что уникальные изменения сохранены в отдельно согласованном архиве. После удаления обновите локальный список веток через `git fetch --prune origin`.

Статус Stable и релизный тег оформляйте после реальной Windows-приёмки. Для опубликованного релиза используйте точный коммит, прошедший сборку, и приложите оба MSI, образ Management и SHA-256.
