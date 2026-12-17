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
