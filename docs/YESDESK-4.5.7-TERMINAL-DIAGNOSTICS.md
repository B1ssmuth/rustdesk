# CMD и PowerShell. Диагностика на пилотном Windows

Используйте установленный Client с новой ветки на компьютере оператора и на пилотной станции. Воспроизведите сбой CMD и PowerShell отдельно с новым корпоративным допуском в Console, RDP и на заблокированном экране. Зафиксируйте UTC-время, этап и код ошибки из вкладки терминала. Повторите в режиме просмотра и с двумя вкладками. Убедитесь, что окно оболочки на рабочем столе сотрудника не появляется.

## Локальная сборка для пилота

Из корня репозитория на Windows x64 проверьте готовность закреплённого локального инструментария и соберите только Windows Client. Команда `-Build` генерирует bridge и выпускает комплект Client MSI/EXE. На уже зарегистрированном пилоте используйте Client MSI для штатной установки с сохранением настроек. Сохраните прежний Client MSI для отката.

```powershell
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Diagnostic -Ref 1f258e191db34af36bd9cb03b795c138f42b0452
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Build -BridgeMode Native -Ref 1f258e191db34af36bd9cb03b795c138f42b0452
```

Установите один и тот же Client на машине оператора и пилотной станции. Текущие Agent и Management 4.5.7 подходят для этого теста. Проверяйте путь установленного серверного процесса Client, поскольку терминальный helper запускается из его EXE.

## Что изменилось в запуске

Management проверяет допуск, после чего Windows выполняет отдельный `LogonUserW(LOGON32_LOGON_INTERACTIVE)` для оператора. Сервер сверяет SID и права токена. `CreateProcessAsUserW` запускает helper с этим первичным токеном и окружением из `CreateEnvironmentBlock` без наследования окружения службы. Профиль Windows явно не загружается. PowerShell запускается с `-NoProfile`, а путь к CMD или PowerShell выбирается из системного каталога. Токен остаётся в исходном Windows-сеансе, выбранном Windows при входе. Сервер сверяет номер сеанса дочернего процесса с номером в токене до возобновления потока.

Раньше `lpDesktop = NULL` означал наследование станции и рабочего стола процесса сервера. Отдельный вход оператора мог не иметь доступа к унаследованным объектам Windows. Теперь корпоративный запуск передаёт пустую строку в `lpDesktop` и позволяет Windows выбрать станцию для входа оператора. Helper дополнительно проверяет, что присоединён к невидимой станции с рабочим столом. Он создаёт ConPTY и оболочку под тем же оператором только после этой проверки. ACL интерактивного рабочего стола и время ожидания не менялись. [CreateProcessAsUserW](https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw) · [Выбор оконной станции Windows](https://learn.microsoft.com/windows/win32/winstation/process-connection-to-a-window-station)

`0xC0000142` означает сбой инициализации DLL процесса. В старом пути он мог произойти до Rust-логирования, поэтому отсутствие файлового лога само по себе не определяет DLL. Выбор станции устраняет зависимость от унаследованного рабочего стола. Подтвердить, что именно он был причиной исходного сбоя, можно только на пилоте. События 3033 для `svchost.exe` и `com_antivirus.dll` без совпадения с процессом helper к такому подтверждению не относятся.

Корпоративный helper больше не зависит от собственного файла журнала. Сервер получает подтверждение входа helper и проверки станции через уже существующий канал с контролем PID. Самозапуск установленного Client оставлен, поскольку он сохраняет прежнюю упаковку и работу ConPTY под оператором. Если процесс продолжит завершаться до отметки `helper_entry`, следующим предметом проверки станет загрузка GUI runner и его DLL до Rust. Выделение небольшого отдельного helper в таком случае потребует отдельной проверки упаковки и подписи.

## Сбор данных на пилоте

Выполните команды по одной. Для `$client` подставьте каталог установленного Client, а для `$logs` — каталог журнала серверного процесса YES Desk на пилотной станции. Для журналов Code Integrity и AppLocker используйте сеанс с штатными правами чтения событий.

```powershell
$since = (Get-Date).AddMinutes(-15)
$client = '<каталог установки YES Desk Client>'
$logs = '<каталог журнала серверного процесса YES Desk>'
Get-ComputerInfo -Property WindowsProductName,WindowsVersion,OsBuildNumber
query session
Get-Item -LiteralPath (Join-Path $client 'librustdesk.dll') | Select-Object Name,Length,@{Name='Version';Expression={$_.VersionInfo.FileVersion}}
Get-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe","$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" | Select-Object Name,@{Name='Version';Expression={$_.VersionInfo.FileVersion}}
Get-ChildItem -LiteralPath $logs -File -Recurse | Select-String -Pattern '\bstage=(helper_[a-z_]+|pipe_[a-z_]+|conpty(?:_io)?|shell_(?:spawn|exit))\b' | ForEach-Object { if ($_.Line -match '(?:Corporate terminal id=-?\d+ |Terminal id=-?\d+ |Terminal helper pid=\d+ )stage=[a-z_]+(?: (?:status=[a-z]+|(?:server_session|token_session|helper_session)=(?:None|Some\(\d+\)|\d+)|visible=false|pid=\d+|code=-?\d+))*') { $Matches[0] } }
Get-WinEvent -FilterHashtable @{LogName='Application';StartTime=$since;Id=1000,1001,1026} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'YES Desk|rustdesk|cmd\.exe|powershell\.exe|conhost\.exe' } | Select-Object TimeCreated,Id,ProviderName
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';StartTime=$since} -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/EXE and DLL';StartTime=$since} -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName
```

| Этап | Что проверить |
| --- | --- |
| `helper_loader` | Наличие Client DLL и зависимостей, события Code Integrity и AppLocker, совместимость архитектур. Код 126 может относиться к DLL или одной из её зависимостей. |
| `helper_bootstrap`, `helper_environment`, `helper_create` | Запуск в установленной конфигурации, Windows-код создания процесса, сеанс из токена оператора. |
| `helper_session`, `helper_created_suspended` | Сравните `token_session` и `helper_session`. При расхождении helper завершается до возобновления потока. |
| `helper_entry`, `helper_desktop` | Первая отметка подтверждает выполнение кода helper. Вторая подтверждает невидимую станцию. Если станция видима или рабочий стол недоступен, оболочка не запускается. |
| `helper_arguments`, `helper_job`, `helper_resume` | Обработку режима helper, привязку к Job Object и начало исполнения потока. |
| `pipe_input`, `pipe_output` | Какой канал успел открыться, код доступа и PID helper. Сравните временные отметки локального журнала с ответом вкладки. |
| `conpty`, `conpty_io`, `shell_spawn`, `shell_exit` | Доступность ConPTY и штатной оболочки, события загрузчика, код раннего выхода. |
| `helper_exit` | Код выхода процесса. Если код отрицательный, преобразуйте его в шестнадцатеричное представление NTSTATUS следующей командой. |

```powershell
'{0:X8}' -f [int]'<код из интерфейса>'
```

## Критерии приёмки

1. Откройте CMD и PowerShell по отдельности, затем две вкладки одновременно. Повторите в режиме просмотра на Console, RDP и заблокированном экране. Ввод, вывод UTF-8, изменение размера и закрытие вкладки должны работать.
2. Выполните в каждой оболочке `whoami`. Проверьте соответствие персональной учётной записи оператора и отсутствие нового окна у сотрудника. Прекратите корпоративный сеанс и проверьте, что оболочки и их дочерние процессы завершились.
3. В серверном журнале сверяйте последовательность `helper_launch` → `helper_created_suspended` → подключение обоих каналов → `helper_entry` → `helper_desktop visible=false` → подтверждение запуска. Сохраните время, этап, числовой код и релевантные идентификаторы событий. Если снова получен `0xC0000142` до `helper_entry`, заведите результат как ранний сбой процесса, не связывая его с конкретной DLL без дополнительных данных.
4. На пилоте убедитесь, что отказ Windows во входе и отзыв AD-допуска прежним образом закрывают доступ. Проверьте повторное подключение корпоративного рабочего стола и отсутствие регрессии обычного подключения.
