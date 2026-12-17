#Requires -Version 7.2
# Read-only source checks. Does not build packages or call Windows Installer.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
$agent = Join-Path $root 'enterprise/agent'
$files = @(Get-ChildItem -Path $PSScriptRoot, $agent -Filter '*.ps1' -File)
foreach ($file in $files) {
    $problems = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$problems)
    if ($problems.Count) { throw "$($file.Name) $($problems[0].Message)" }
}
$clientXml = [xml](Get-Content (Join-Path $root 'res/msi/Package/Package.wxs') -Raw)
$agentXml = [xml](Get-Content (Join-Path $agent 'msi/Agent.wxs') -Raw)
foreach ($package in $clientXml.Wix.Package, $agentXml.Wix.Package) {
    if ($package.Scope -ne 'perMachine' -or $package.MajorUpgrade.AllowSameVersionUpgrades -ne 'yes' -or
        $package.MajorUpgrade.Schedule -ne 'afterInstallInitialize') {
        throw "Unexpected same-version upgrade policy for $($package.Name)"
    }
}
foreach ($service in 'YESDeskAgent', 'YESDeskMaintenance') {
    $install = $agentXml.SelectNodes("//*[local-name()='ServiceInstall' and @Name='$service']")
    $control = $agentXml.SelectNodes("//*[local-name()='ServiceControl' and @Name='$service' and @Stop='both' and @Remove='uninstall' and @Wait='yes']")
    if ($install.Count -ne 1 -or $control.Count -ne 1) { throw "Invalid lifecycle for $service" }
}
$project = [xml](Get-Content (Join-Path $agent 'WindowsAgent/WindowsAgent.csproj') -Raw)
if ($agentXml.Wix.Package.Version -ne $project.Project.PropertyGroup.Version) { throw 'Agent version mismatch' }
$installScript = Get-Content (Join-Path $agent 'Install-YesDesk.ps1') -Raw
if (!$installScript.Contains($agentXml.Wix.Package.UpgradeCode, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Agent identity mismatch in deployment script'
}
Write-Output "Parsed $($files.Count) scripts. Client and Agent WiX source checks passed."

# Load just the pure comparison, without running the deployment entry point.
$tree = [System.Management.Automation.Language.Parser]::ParseInput($installScript, [ref]$null, [ref]$null)
$comparison = $tree.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-PackageVersion'
}, $false)
$compare = $comparison.Body.GetScriptBlock()
$clientFamily = [guid]'1a8ac87b-b936-5aa9-ae11-219b6d3a8b59'
$agentFamily = [guid]$agentXml.Wix.Package.UpgradeCode
foreach ($case in @(
    @($clientFamily, '4.5.8', '4.5.8', $true),
    @($clientFamily, '4.5.8.30455600', '4.5.8', $true),
    @($clientFamily, '4.5.8.2147483648', '4.5.8', $false),
    @($clientFamily, '4.5.8.x', '4.5.8', $false),
    @($clientFamily, '4.5.7.1', '4.5.8', $false),
    @($clientFamily, '4.5.8.1', '4.5.0', $false),
    @($agentFamily, '4.5.8.1', '4.5.8', $false),
    @($agentFamily, '4.5.8', '4.5.8', $true)
)) {
    $family, $actual, $expected, $wanted = $case
    if ((& $compare $family $actual $expected) -ne $wanted) { throw "Incorrect version decision for $family $actual $expected" }
}
Write-Output 'MSI version cases passed.'
