# Локальная сборка 4.5.8

Собирает владелец. Зафиксируйте SHA и используйте один чистый checkout для всех компонентов. Сохраните исходные Cargo.lock, pubspec.lock и версии из рабочего окружения. Нужны Windows x64, PowerShell 7.2+, Rust 1.75 MSVC, Visual Studio с C++, Windows SDK, Flutter, .NET 8 и настроенная среда WiX. Подставьте собственные значения вместо угловых скобок.

~~~powershell
git status --short --branch
git rev-parse HEAD
pwsh -NoProfile -File .\scripts\check-yesdesk-packaging.ps1
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Diagnostic
cargo +1.75.0 check --locked --lib --features hwcodec,vram,flutter --target x86_64-pc-windows-msvc
cargo +1.75.0 check --locked --tests --manifest-path tools/terminal-helper/Cargo.toml --target x86_64-pc-windows-msvc
pwsh -NoProfile -File .\scripts\build-windows-local.ps1 -Build -BridgeMode Native -Ref HEAD -EnterpriseConfig '<полный путь к конфигурации Client>' -Cleanup
pwsh -NoProfile -File .\enterprise\agent\Build-Agent.ps1 -MaintenancePublicKey '<действующий публичный ключ обслуживания SPKI DER в Base64>' -Cleanup
~~~

Стандартный скрипт Client выпускает MSI и portable, включает Terminal Helper и проверяет его хеш. Скрипт Agent сравнивает извлечённый EXE с только что опубликованным по SHA-256. Сохраните оба SHA256SUMS.txt раздельно, логи и идентификатор коммита. Старые артефакты с тем же номером версии должны храниться отдельно. Параметр Cleanup очищает промежуточные каталоги.

Сборка Linux-образа из корня того же коммита на машине сборки владельца

~~~bash
docker build --platform linux/amd64 -t "yesdesk-management:4.5.8-$(git rev-parse --short HEAD)" enterprise/management
~~~

Для варианта Compose с локальной сборкой используйте [инструкцию перехода](DEPLOYMENT.md). Отдельно разворачивать Terminal Helper или новый серверный сервис не нужно.
