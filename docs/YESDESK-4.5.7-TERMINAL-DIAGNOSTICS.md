# CMD и PowerShell. Диагностика на пилотном Windows

Используйте установленный Client с новой ветки на компьютере оператора и на пилотной станции. Воспроизведите сбой CMD и PowerShell отдельно с новым корпоративным допуском в Console, RDP и на заблокированном экране. Зафиксируйте UTC-время, этап и код ошибки из вкладки терминала. Повторите в режиме просмотра и с двумя вкладками. Убедитесь, что окно оболочки на рабочем столе сотрудника не появляется.

На пилотной станции выполните команды по одной. Для `$client` и `$logs` подставьте фактический каталог Client и каталог логов соответствующего процесса YES Desk. Служебный процесс и helper персонального оператора могут писать в разные профили Windows. Снимите выборку из обоих каталогов, если они доступны. Для журналов Code Integrity и AppLocker используйте сеанс с штатными правами чтения событий.

```powershell
$since = (Get-Date).AddMinutes(-15)
$client = '<каталог установки YES Desk Client>'
$logs = '<каталог журнала службы или helper>'
Get-ComputerInfo -Property WindowsProductName,WindowsVersion,OsBuildNumber
query session
Get-Item -LiteralPath (Join-Path $client 'librustdesk.dll') | Select-Object Name,Length,@{Name='Version';Expression={$_.VersionInfo.FileVersion}}
Get-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe","$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" | Select-Object Name,@{Name='Version';Expression={$_.VersionInfo.FileVersion}}
Get-ChildItem -LiteralPath $logs -File -Recurse | Select-String -Pattern '\bstage=(helper_[a-z_]+|pipe_[a-z_]+|conpty(?:_io)?|shell_(?:spawn|exit))\b' | ForEach-Object { if ($_.Line -match '(?:Terminal id=-?\d+ |Terminal helper (?:pid=\d+ )?)stage=[a-z_]+(?: (?:status=[a-z]+|token_session=(?:None|Some\(\d+\))|pid=\d+|session=(?:None|Some\(\d+\))|code=-?\d+))*') { $Matches[0] } }
Get-WinEvent -FilterHashtable @{LogName='Application';StartTime=$since;Id=1000,1001,1026} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'YES Desk|rustdesk|cmd\.exe|powershell\.exe|conhost\.exe' } | Select-Object TimeCreated,Id,ProviderName
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-CodeIntegrity/Operational';StartTime=$since} -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-AppLocker/EXE and DLL';StartTime=$since} -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,ProviderName
```

| Этап | Что проверить |
| --- | --- |
| `helper_loader` | Наличие Client DLL и зависимостей, события Code Integrity и AppLocker, совместимость архитектур. Код 126 может относиться к DLL или одной из её зависимостей. |
| `helper_bootstrap`, `helper_environment`, `helper_create` | Запуск в установленной конфигурации, Windows-код создания процесса, сеанс из токена оператора. |
| `helper_arguments`, `helper_job`, `helper_resume` | Обработку режима helper, привязку к Job Object и начало исполнения потока. |
| `pipe_input`, `pipe_output` | Какой канал успел открыться, код доступа и PID helper. Сравните временные отметки локального журнала с ответом вкладки. |
| `conpty`, `conpty_io`, `shell_spawn`, `shell_exit` | Доступность ConPTY и штатной оболочки, события загрузчика, код раннего выхода. |
| `helper_exit` | Код выхода процесса. Если код отрицательный, преобразуйте его в шестнадцатеричное представление NTSTATUS следующей командой. |

```powershell
'{0:X8}' -f [int]'<код из интерфейса>'
```

Сохраните только время, этап, числовой код и релевантные идентификаторы событий. Фактическая причина исходного Windows 1460 считается установленной после воспроизводимой корреляции кода и этапа на пилотной станции.
