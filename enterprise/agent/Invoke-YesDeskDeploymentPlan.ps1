#Requires -Version 7.2
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Plan,
    [Parameter(Mandatory)][ValidateSet('gpo','ksc')][string] $Provider,
    [Parameter(Mandatory)][string] $ClientMsi,
    [Parameter(Mandatory)][string] $AgentMsi,
    [Parameter(Mandatory)][string] $ClientManifest,
    [Parameter(Mandatory)][string] $AgentManifest,
    [Parameter(Mandatory)][uri] $Api,
    [Parameter(Mandatory)][string] $IdServer,
    [string] $RelayServer,
    [string] $TransportPublicKey,
    [uri] $Broker,
    [string] $CertificateIssuer
)

$ErrorActionPreference = 'Stop'
$planFile = Get-Item -LiteralPath $Plan
if ($planFile -isnot [IO.FileInfo] -or $planFile.Length -gt 131072) {
    throw 'Invalid YES Desk deployment plan.'
}
$job = Get-Content -LiteralPath $planFile.FullName -Raw | ConvertFrom-Json
if ($job.provider -cne $Provider -or $job.version -cne '4.5.0' -or
    $job.targets.Count -lt 1 -or $job.targets.Count -gt 100) {
    throw 'Unexpected provider, version or targets in the YES Desk deployment plan.'
}
$computer = Get-CimInstance Win32_ComputerSystem
if (!$computer.PartOfDomain) { throw 'A domain member is required.' }
$hostName = "$($computer.DNSHostName).$($computer.Domain)".TrimEnd('.').ToLowerInvariant()
$matches = @($job.targets | Where-Object { $_.host -ceq $hostName })
if ($matches.Count -eq 0) {
    @{ host = $hostName; result = 'not_targeted' } | ConvertTo-Json -Compress
    return
}
if ($matches.Count -ne 1) { throw 'The target occurs more than once in the plan.' }

$install = @{
    ClientMsi = $ClientMsi
    AgentMsi = $AgentMsi
    ClientManifest = $ClientManifest
    AgentManifest = $AgentManifest
    Api = $Api
    IdServer = $IdServer
    ExpectedVersion = $job.version
}
foreach ($key in @('RelayServer', 'TransportPublicKey', 'Broker', 'CertificateIssuer')) {
    if ($PSBoundParameters.ContainsKey($key)) { $install[$key] = $PSBoundParameters[$key] }
}
$statusPath = 'HKLM:\SOFTWARE\YES Apart\YES Desk\Deployment'
function Set-DeploymentStatus([string] $State) {
    $report = @{
        host = $hostName
        provider = $Provider
        version = $job.version
        state = $State
        observed_at = [DateTimeOffset]::UtcNow.ToString('o')
    }
    if (!(Test-Path -LiteralPath $statusPath)) { New-Item -Path $statusPath -Force | Out-Null }
    Set-ItemProperty -LiteralPath $statusPath -Name 'Status' -Value (
        ConvertTo-Json -InputObject $report -Compress)
}

$mutex = [Threading.Mutex]::new($false, 'Global\YESDesk.DeploymentPlan')
$owned = $false
try {
    try { $owned = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
    if (!$owned) { throw 'A YES Desk deployment plan is already running on this computer.' }
    Set-DeploymentStatus 'installing'
    try {
        & (Join-Path $PSScriptRoot 'Install-YesDesk.ps1') @install
    } catch {
        Set-DeploymentStatus 'failed'
        throw
    }
    Set-DeploymentStatus 'inventory_accepted'
} finally {
    if ($owned) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
