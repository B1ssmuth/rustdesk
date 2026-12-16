#Requires -Version 7.2
param([string] $Root, [switch] $Cleanup, [ValidatePattern('^[A-Za-z0-9+/=]{100,256}$')][string] $MaintenancePublicKey)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
. (Join-Path $PSScriptRoot '..\..\scripts\windows-build-common.ps1')
. (Join-Path $PSScriptRoot '..\..\scripts\windows-build-verify.ps1')
$layout = Get-YesDeskLayout $Root
Set-YesDeskEnvironment $layout
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$dotnet = Join-Path $layout.Dotnet 'dotnet.exe'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
$run = Join-Path $layout.Runs "agent-$stamp-$PID"
$agent = Join-Path $run 'publish'
$packages = Join-Path $run 'artifacts'
$log = Start-BuildLog $layout 'agent-build'
try {
    $source = 'https://api.nuget.org/v3/index.json'
    $agentProject = Join-Path $run 'agent-source'
    $wixProject = Join-Path $run 'wix-source'
    foreach ($project in @(@{ Name = 'WindowsAgent'; Destination = $agentProject },
                           @{ Name = 'msi'; Destination = $wixProject })) {
        New-Item -ItemType Directory -Path $project.Destination | Out-Null
        Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot $project.Name) |
            Where-Object { $_.Name -notin 'bin', 'obj' } |
            Copy-Item -Destination $project.Destination -Recurse
    }
    Invoke-BuildCommand $dotnet @('publish', (Join-Path $agentProject 'WindowsAgent.csproj'),
        '-c', 'Release', '-o', $agent, "-p:RestoreSources=$source")
    $exe = Join-Path $agent 'YesDeskAgent.exe'
    Assert-X64Executable $exe
    Invoke-BuildCommand $exe @('--version')
    $wixArgs = @('build', (Join-Path $wixProject 'Agent.wixproj'),
        '-c', 'Release', '-o', $packages, "-p:AgentOutput=$agent", "-p:RestoreSources=$source")
    if ($MaintenancePublicKey) { $wixArgs += "-p:MaintenancePublicKey=$MaintenancePublicKey" }
    Invoke-BuildCommand $dotnet $wixArgs
    $msi = Get-Item -LiteralPath (Join-Path $packages 'YESDesk-Agent-x64.msi')
    Assert-YesDeskAgentMsi $msi.FullName
    # Administrative extraction uses the MSI's embedded cabinet without installing the service.
    $extract = Join-Path $run 'msi-payload'
    $extractLog = Join-Path $run 'msi-payload.log'
    $extractArgs = @('/a', ('"' + $msi.FullName + '"'), '/qn', ('TARGETDIR="' + $extract + '"'),
                     '/L*v', ('"' + $extractLog + '"'))
    $msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $extractProcess = Start-Process -FilePath $msiexec -ArgumentList $extractArgs -Wait -PassThru
    if ($extractProcess.ExitCode -ne 0) {
        throw "Cannot extract Agent MSI, exit code $($extractProcess.ExitCode). See $extractLog"
    }
    $payload = @(Get-ChildItem -LiteralPath $extract -Filter 'YesDeskAgent.exe' -File -Recurse)
    $agentHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    if ($payload.Count -ne 1 -or (Get-FileHash -LiteralPath $payload[0].FullName -Algorithm SHA256).Hash -ne $agentHash) {
        throw 'The Agent MSI payload differs from the executable just published.'
    }
    Write-Host "Verified embedded Agent SHA-256: $agentHash"
    $checksum = (Get-FileHash -LiteralPath $msi.FullName).Hash.ToLowerInvariant()
    "$checksum  $($msi.Name)" | Set-Content -LiteralPath (Join-Path $packages 'SHA256SUMS.txt') -Encoding ascii
    Write-Host "Verified Windows service MSI: $($msi.FullName)"
    if ($Cleanup) {
        try {
            Clear-YesDeskBuildIntermediates $run @($agentProject, $wixProject, $agent, $extract)
        } catch {
            Write-Warning "Verified artifacts remain at $packages. Cleanup incomplete: $_"
        }
    }

} finally {
    Stop-Transcript | Out-Null
}
