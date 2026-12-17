#Requires -Version 7.2
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $ClientMsi,
    [Parameter(Mandatory)][string] $AgentMsi,
    [Parameter(Mandatory)][string] $ClientManifest,
    [Parameter(Mandatory)][string] $AgentManifest,
    [Parameter(Mandatory)][uri] $Api,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?$')][string] $IdServer,
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?$')][string] $RelayServer,
    [ValidatePattern('^[A-Za-z0-9+/]{43}=$')][string] $TransportPublicKey,
    [switch] $PrepareOnly,
    [string] $IdentityFile,
    [ValidateRange(45, 600)][int] $WaitSeconds = 120,
    [ValidatePattern('^\d+\.\d+\.\d+$')][string] $ExpectedVersion
)

$ErrorActionPreference = 'Stop'
if (!$IsWindows -or ![Environment]::Is64BitProcess -or !$Api.IsAbsoluteUri -or
    $Api.Scheme -ne 'https' -or $Api.UserInfo -or $Api.Query -or $Api.Fragment) {
    throw 'Use elevated PowerShell x64 and an approved HTTPS Management API URL.'
}
foreach ($server in @($IdServer, $RelayServer) | Where-Object { $_ }) {
    $endpoint = $null
    if (![uri]::TryCreate("https://$server", [UriKind]::Absolute, [ref] $endpoint) -or $endpoint.Port -eq 0) {
        throw 'Specify a valid transport server and port.'
    }
}
if (!(Get-CimInstance Win32_ComputerSystem).PartOfDomain) { throw 'Join this computer to the domain first.' }

function Test-PackageVersion {
    param([guid] $Family, [string] $Actual, [string] $Expected)
    if ($Actual -ceq $Expected) { return $true }
    # Client preprocessing appends a numeric build revision. The manifest still
    # pins the exact MSI. Agent and legacy deployment plans keep exact matching.
    if ($Family -ne [guid]'1a8ac87b-b936-5aa9-ae11-219b6d3a8b59' -or $Expected -cne '4.5.8') {
        return $false
    }
    return ($Actual -cmatch '^4\.5\.8\.([0-9]{1,10})\z' -and [long]$Matches[1] -le [int]::MaxValue)
}

function Get-VerifiedPackage([string] $Path, [string] $Manifest, [guid] $Family) {
    $file = Get-Item -LiteralPath $Path
    if ($file -isnot [IO.FileInfo] -or $file.Extension -ne '.msi' -or
        $file.Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) {
        throw 'Provide a local MSI in the administrator-controlled staging directory.'
    }
    $manifestEntry = '^([0-9a-f]{64})[ \t]+\*?' + [regex]::Escape($file.Name) + '$'
    $hashes = @(Get-Content -LiteralPath $Manifest | ForEach-Object {
        if ($_ -match $manifestEntry) { $Matches[1] }
    })
    if ($hashes.Count -ne 1) { throw "Expected one SHA-256 entry for $($file.Name) in the build manifest." }
    if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $hashes[0]) {
        throw "MSI SHA-256 mismatch for $($file.Name)."
    }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($file.FullName, 0))
    function Read-MsiProperty([string] $Property) {
        $query = 'SELECT `Value` FROM `Property` WHERE `Property` = ''' + $Property + ''''
        $view = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @($query))
        try {
            $null = $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
            $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
            $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, @(1))
        } finally { $null = $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) }
    }
    if ([guid] (Read-MsiProperty 'UpgradeCode') -ne $Family) {
        throw "Unexpected MSI product family for $($file.Name)."
    }
    if ($ExpectedVersion -and !(Test-PackageVersion $Family (Read-MsiProperty 'ProductVersion') $ExpectedVersion)) {
        throw "Unexpected MSI version for $($file.Name)."
    }
    $file.FullName
}

function Install-Package([string] $Path, [string] $Component, [string[]] $Properties = @()) {
    $arguments = @('/i', ('"' + $Path + '"'), '/qn', '/norestart') + $Properties
    $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -in 1641, 3010) { throw "$Component requires a reboot. Rerun after reboot." }
    if ($process.ExitCode -ne 0) { throw "$Component installation failed (MSI $($process.ExitCode)). See the Windows Application log (MsiInstaller)." }
}

function Start-AutomaticService([string] $Name) {
    Set-Service -Name $Name -StartupType Automatic
    if ((Get-Service -Name $Name).Status -ne 'Running') { Start-Service -Name $Name }
    (Get-Service -Name $Name).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
}

function Invoke-InstalledClient([string] $Path, [string[]] $Arguments) {
    $start = [Diagnostics.ProcessStartInfo]::new($Path)
    $start.WorkingDirectory = Split-Path -Parent $Path
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::Start($start)
    try {
        $output = $process.StandardOutput.ReadToEndAsync()
        if (!$process.WaitForExit(20000)) {
            $process.Kill()
            throw 'The installed client did not answer the deployment command.'
        }
        if ($process.ExitCode -ne 0) { throw 'The installed client deployment command failed.' }
        $output.GetAwaiter().GetResult().Trim()
    } finally { $process.Dispose() }
}

function Get-EnrollmentIdentity([string] $DeskId) {
    $hostname = [Environment]::MachineName
    if ($hostname -notmatch '^[A-Za-z0-9-]{1,63}$') { throw 'Unexpected Windows computer name.' }
    Add-Type -AssemblyName System.DirectoryServices
    $domain = [DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    try {
        $directory = $domain.GetDirectoryEntry()
        $auth = [DirectoryServices.AuthenticationTypes]
        $directory.AuthenticationType = $auth::Secure -bor $auth::Signing -bor $auth::Sealing
        $search = [DirectoryServices.DirectorySearcher]::new($directory)
        try {
            $search.Filter = '(&(objectCategory=computer)(sAMAccountName=' + $hostname + '$))'
            $search.ClientTimeout = [TimeSpan]::FromSeconds(10)
            $search.ServerTimeLimit = [TimeSpan]::FromSeconds(8)
            [void] $search.PropertiesToLoad.AddRange(@('dNSHostName', 'objectSid'))
            $computer = $search.FindOne()
            if (!$computer -or !$computer.Properties['dnshostname'].Count -or !$computer.Properties['objectsid'].Count) {
                throw 'The computer account lacks a DNS name or objectSid in AD.'
            }
            $sid = [Security.Principal.SecurityIdentifier]::new([byte[]] $computer.Properties['objectsid'][0], 0)
            [ordered] @{
                id = ([guid] (Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Cryptography' MachineGuid)).ToString()
                hostname = $hostname
                dns_name = ([string] $computer.Properties['dnshostname'][0]).TrimEnd('.').ToLowerInvariant()
                computer_sid = $sid.Value
                yesdesk_id = $DeskId
            }
        } finally {
            $search.Dispose()
            $directory.Dispose()
        }
    } finally { $domain.Dispose() }
}

function Set-ManagementEndpoint([string] $Url) {
    $admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
    $acl = [Security.AccessControl.RegistrySecurity]::new()
    $acl.SetOwner($admin)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($admin, $system, $users)) {
        $rights = if ($sid -eq $users) { 'ReadKey' } else { 'FullControl' }
        $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($sid, $rights, 'Allow'))
    }
    $path = 'HKLM:\SOFTWARE\YES Apart\YES Desk\Enterprise'
    if (!(Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
    Set-Acl -LiteralPath $path -AclObject $acl
    New-ItemProperty -LiteralPath $path -Name 'ManagementUrl' -PropertyType String -Value $Url -Force | Out-Null
}

$mutex = [Threading.Mutex]::new($false, 'Global\YESDesk.SplitDeployment')
$owned = $false
$report = [ordered] @{ computer = $env:COMPUTERNAME; phase = 'packages'; result = 'pending' }
try {
    try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (!$owned) { throw 'A YES Desk deployment is already running on this computer.' }
    $client = Get-VerifiedPackage $ClientMsi $ClientManifest '1a8ac87b-b936-5aa9-ae11-219b6d3a8b59'
    $agent = Get-VerifiedPackage $AgentMsi $AgentManifest '4250c5db-5e09-44ab-816c-4082bb30deb6'
    $root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'YESDeskAgent'
    $agentToken = Join-Path $root 'agent.token'
    $previousTokenHash = $null
    if (Test-Path -LiteralPath $agentToken -PathType Leaf) {
        & (Join-Path $PSScriptRoot 'Provision-Agent.ps1') -Api $Api -VerifyExisting
        $previousTokenHash = (Get-FileHash -LiteralPath $agentToken -Algorithm SHA256).Hash
    }
    $clientExe = Join-Path $env:ProgramFiles 'YES Desk\YES_Desk.exe'
    $previousId = ''
    $existingClient = Get-Service -Name 'YES Desk' -ErrorAction SilentlyContinue
    if ($existingClient) {
        if (!(Test-Path -LiteralPath $clientExe -PathType Leaf) -or !(Get-ItemPropertyValue `
            'HKLM:\SOFTWARE\YES Apart\YES Desk\Installer' 'ExecutableName' -ErrorAction SilentlyContinue)) {
            throw 'An existing YES Desk service is outside the split MSI upgrade path. Follow the migration guide.'
        }
        Start-AutomaticService 'YES Desk'
        $previousId = Invoke-InstalledClient $clientExe @('--yesdesk-service-id')
        # Older split clients expose this identity through the existing CLI.
        if ($previousId -cnotmatch '^[A-Za-z0-9_-]{4,32}$') {
            $previousId = Invoke-InstalledClient $clientExe @('--get-id')
        }
        if ($previousId -cnotmatch '^[A-Za-z0-9_-]{4,32}$') { throw 'Could not record the existing YES Desk ID before upgrade.' }
    }

    $report.phase = 'client_msi'
    Install-Package $client 'YES Desk Client' @('YESDESK_LAUNCH_APP=0', 'INSTALLPRINTER=0')
    Start-AutomaticService 'YES Desk'
    $report.client_service = 'Running (Automatic)'
    $report.phase = 'transport_configuration'
    $transport = [ordered] @{ 'custom-rendezvous-server' = $IdServer }
    if ($RelayServer) { $transport['relay-server'] = $RelayServer }
    if ($TransportPublicKey) {
        $configuredKey = Invoke-InstalledClient $clientExe @('--option', 'key')
        if (!$configuredKey) { $transport['key'] = $TransportPublicKey }
        elseif ($configuredKey -cne $TransportPublicKey) {
            throw 'Existing transport key differs. Preserve it and verify the site configuration before continuing.'
        }
    }
    foreach ($entry in $transport.GetEnumerator()) {
        if ((Invoke-InstalledClient $clientExe @('--option', $entry.Key)) -cne $entry.Value) {
            $null = Invoke-InstalledClient $clientExe @('--option', $entry.Key, $entry.Value)
        }
        if ((Invoke-InstalledClient $clientExe @('--option', $entry.Key)) -cne $entry.Value) {
            throw "Client did not confirm the requested $($entry.Key) setting."
        }
    }
    $deskId = Invoke-InstalledClient $clientExe @('--yesdesk-service-id')
    if ($deskId -cnotmatch '^[A-Za-z0-9_-]{4,32}$') { throw 'The running YES Desk service did not return a valid ID.' }
    if ($previousId -and $deskId -cne $previousId) { throw 'The service ID changed during the upgrade.' }
    Set-ManagementEndpoint $Api.AbsoluteUri.TrimEnd('/')
    $report.phase = 'domain_identity'
    $report.identity = Get-EnrollmentIdentity $deskId
    if ($IdentityFile) {
        $report.identity | ConvertTo-Json -Compress | Set-Content -LiteralPath $IdentityFile -Encoding utf8NoBOM
    }

    $report.phase = 'agent_msi'
    Install-Package $agent 'YES Desk Agent'
    if ($previousTokenHash -and (!(Test-Path -LiteralPath $agentToken -PathType Leaf) -or
        (Get-FileHash -LiteralPath $agentToken -Algorithm SHA256).Hash -ne $previousTokenHash)) {
        throw 'The existing agent token changed during installation.'
    }
    Start-AutomaticService 'YESDeskAgent'
    $report.agent_service = 'Running (Automatic)'
    $registered = Test-Path -LiteralPath $agentToken -PathType Leaf
    if ($PrepareOnly) {
        $report.result = 'awaiting_verification'
        return
    }
    $report.phase = 'agent_provisioning'
    if (!$registered) {
        if ((Get-Service -Name YESDeskAgent).Status -ne 'Stopped') {
            Stop-Service -Name YESDeskAgent
            (Get-Service -Name YESDeskAgent).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
        }
        $report.agent_service = 'Stopped (provisioning)'
        $registered = Test-Path -LiteralPath $agentToken -PathType Leaf
    }
    if ($registered) {
        & (Join-Path $PSScriptRoot 'Provision-Agent.ps1') -Api $Api -VerifyExisting
    } else {
        Write-Host ($report.identity | ConvertTo-Json -Compress)
        & (Join-Path $PSScriptRoot 'Provision-Agent.ps1') -Api $Api -Managed
    }
    $began = [DateTimeOffset]::UtcNow
    Start-AutomaticService 'YESDeskAgent'
    $report.agent_service = 'Running (Automatic)'
    $report.phase = 'inventory_submission'
    $statusPath = Join-Path $root 'deployment-status.json'
    $deadline = $began.AddSeconds($WaitSeconds)
    $observed = $null
    do {
        if (Test-Path -LiteralPath $statusPath -PathType Leaf) {
            $status = Get-Content -LiteralPath $statusPath -Raw | ConvertFrom-Json
            if ([DateTimeOffset] $status.observed_at -ge $began) {
                $observed = "$($status.phase)"
                if ($status.http_status) { $observed += " (HTTP $($status.http_status))" }
                elseif ($status.failure) { $observed += " ($($status.failure))" }
                if ($status.phase -eq 'inventory_accepted' -and
                    (Test-Path -LiteralPath $agentToken -PathType Leaf)) {
                    $report.result = 'inventory_accepted'
                    $report.heartbeat_accepted_at = $status.observed_at
                    return
                }
                if ($status.phase -eq 'enrollment' -and $status.http_status -in 400, 401, 403, 422) { break }
            }
        }
        Start-Sleep -Seconds 2
    } while ([DateTimeOffset]::UtcNow -lt $deadline)
    if (!$observed) { $observed = 'no fresh agent status; check the YESDeskAgent Application event log and package version' }
    throw "The agent did not complete enrollment and inventory: $observed."
} catch {
    $report.result = 'failed'
    throw
} finally {
    Write-Host ($report | ConvertTo-Json -Depth 4)
    if ($owned) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
