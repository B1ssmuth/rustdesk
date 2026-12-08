param([string] $Json)
$ErrorActionPreference = 'Stop'
$request = ConvertFrom-Json -InputObject $Json

function Test-ProtectedService($Entry) {
    if ($Entry.Name -notmatch '^[a-zA-Z0-9_. -]{1,128}$' -or
        $Entry.Name -match '(?i)yes[\s_-]*(?:desk|itech)|rustdesk|hbbclient' -or
        $Entry.Name -in @('WinRM', 'sshd', 'TermService', 'RpcSs', 'RpcEptMapper', 'EventLog',
            'BFE', 'MpsSvc', 'SamSs', 'LSM', 'DcomLaunch', 'PlugPlay', 'Power', 'Schedule',
            'WinDefend', 'WdNisSvc', 'SecurityHealthService', 'wscsvc', 'LanmanWorkstation',
            'LanmanServer', 'Netlogon', 'Dnscache', 'Dhcp', 'gpsvc', 'CryptSvc', 'Winmgmt',
            'avp', 'klnagent')) { return $true }

    # Restrict mutations to standalone executable services. Reject ambiguous image paths.
    $command = [Environment]::ExpandEnvironmentVariables([string] $Entry.PathName)
    if ($command -notmatch '^(?:"([a-z]:\\[^"]+?\.exe)"|([a-z]:\\[^\s"]+?\.exe))(?:\s|$)') {
        return $true
    }
    $binary = [IO.Path]::GetFullPath($Matches[1] + $Matches[2])
    $windowsPath = [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\') + '\'
    if ($binary.StartsWith($windowsPath, [StringComparison]::OrdinalIgnoreCase) -or
        $binary -match '(?i)yes[\s_-]*(?:desk|itech)|rustdesk|hbbclient') { return $true }

    $controller = Get-Service -Name $Entry.Name
    return $controller.ServiceType -ne [ServiceProcess.ServiceType]::Win32OwnProcess -or
        $controller.DependentServices.Count -gt 0
}

if ($request.operation -ceq 'service_list') {
    $rows = @(
        foreach ($entry in Get-CimInstance Win32_Service) {
            @{
                name = $entry.Name
                display = $entry.DisplayName
                status = $entry.State
                mode = if ($entry.DelayedAutoStart -and $entry.StartMode -eq 'Auto') {
                    'DelayedAuto'
                } else { $entry.StartMode }
            }
        }
    )
    ConvertTo-Json -InputObject @{ rows = $rows } -Depth 3 -Compress
    return
}

$name = [string] $request.service
if ($name -notmatch '^[a-zA-Z0-9_. -]{1,128}$') { throw 'Invalid service name.' }
$entry = Get-CimInstance Win32_Service -Filter "Name='$name'"
if (!$entry -or (Test-ProtectedService $entry)) { throw 'Service is unavailable or protected.' }
$controller = Get-Service -Name $name
switch -CaseSensitive ($request.operation) {
    service_start {
        Start-Service -InputObject $controller
        $controller.WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    }
    service_stop {
        Stop-Service -InputObject $controller -Confirm:$false
        $controller.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
    }
    service_restart {
        Restart-Service -InputObject $controller -Confirm:$false
        $controller.WaitForStatus('Running', [TimeSpan]::FromSeconds(10))
    }
    service_mode {
        if ($request.mode -cnotin @('Automatic', 'Manual', 'Disabled')) {
            throw 'Invalid startup type.'
        }
        Set-Service -InputObject $controller -StartupType $request.mode
    }
    default { throw 'Unsupported service operation.' }
}
ConvertTo-Json -InputObject @{ changed = $true } -Compress
