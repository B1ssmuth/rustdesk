param([string] $Json)
$ErrorActionPreference = 'Stop'
$request = ConvertFrom-Json -InputObject $Json
if ($request.operation -cne 'deployment_status') { throw 'Unsupported deployment operation.' }
$statusPath = 'HKLM:\SOFTWARE\YES Apart\YES Desk\Deployment'
$report = $null
if (Test-Path -LiteralPath $statusPath) {
    $value = Get-ItemProperty -LiteralPath $statusPath
    if ($value.Status) { $report = ConvertFrom-Json -InputObject $value.Status }
}
ConvertTo-Json -InputObject @{ report = $report } -Depth 3 -Compress
