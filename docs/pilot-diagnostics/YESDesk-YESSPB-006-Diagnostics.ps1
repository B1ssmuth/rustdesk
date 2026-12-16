#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1,168)][int]$Hours = 24,
    [ValidatePattern('^S-1-[0-9]+(?:-[0-9]+){1,15}$')][string]$SettingsOwnerSid
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this collector on Windows.' }

$targetPattern = '(?i)CPU[\s-]*Z|CrystalDiskInfo|Lightshot|Google\s+Chrome|Google Chrome'
$uninstall = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
$policyPath = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\AppMgmt'
$views = if ([Environment]::Is64BitOperatingSystem) { 'Registry64','Registry32' } else { 'Registry32' }
$trustedWriters = 'S-1-5-18','S-1-5-32-544','S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$registryWrite = [int64]([Security.AccessControl.RegistryRights]::SetValue -bor [Security.AccessControl.RegistryRights]::Delete -bor
    [Security.AccessControl.RegistryRights]::ChangePermissions -bor [Security.AccessControl.RegistryRights]::TakeOwnership)
$fileWrite = [int64]([Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData -bor
    [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
    [Security.AccessControl.FileSystemRights]::WriteAttributes -bor [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor
    [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership)
$quietFlags = '/s','/silent','/verysilent','/quiet','/qn','--silent','--quiet'
$reportableFlags = $quietFlags + @('/norestart','/suppressmsgboxes','--uninstall','--system-level','--verbose-logging','--force-uninstall')
$programRoots = @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'), $env:ProgramW6432 |
    Where-Object { $_ } | Sort-Object -Unique)

function ErrorSummary($Record) {
    [ordered]@{
        type = $Record.Exception.GetType().FullName
        hresult = ('0x{0:X8}' -f $Record.Exception.HResult)
        win32 = if ($Record.Exception -is [ComponentModel.Win32Exception]) { $Record.Exception.NativeErrorCode }
    }
}

function DigestText([string]$Text) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::Unicode.GetBytes($Text))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function InspectAcl($Acl, [int64]$WriteMask, [bool]$Registry) {
    $owner = $Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $access = @($Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {
        $rights = if ($Registry) { $_.RegistryRights } else { $_.FileSystemRights }
        $entrySid = $_.IdentityReference.Value
        $counts = $_.AccessControlType -eq 'Allow' -and
            -not $_.PropagationFlags.HasFlag([Security.AccessControl.PropagationFlags]::InheritOnly) -and
            (([int64]$rights -band $WriteMask) -ne 0)
        [ordered]@{
            sid = $entrySid; type = [string]$_.AccessControlType; rights = [string]$rights
            rights_mask = [int64]$rights; inherited = $_.IsInherited; propagation = [string]$_.PropagationFlags
            rejected_writer_in_current_agent = $counts -and $trustedWriters -notcontains $entrySid
        }
    })
    $discretionary = [Security.AccessControl.RawSecurityDescriptor]::new(
        $Acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access))
    [ordered]@{
        owner_sid = $owner; trusted_owner_in_current_agent = $trustedWriters -contains $owner
        dacl_present = $null -ne $discretionary.DiscretionaryAcl
        access = $access
    }
}

function ReadRegistryAcl($Key) {
    try { InspectAcl ($Key.GetAccessControl()) $registryWrite $true }
    catch { [ordered]@{ status = 'unreadable'; error = ErrorSummary $_ } }
}

function ReadRegisteredCommand($Key, [string]$ValueName) {
    $registered = $Key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($registered -isnot [string] -or $registered.Length -eq 0) { return [ordered]@{ present = $null -ne $registered; status = 'empty_or_not_string' } }
    $result = [ordered]@{ present = $true; registry_kind = [string]$Key.GetValueKind($ValueName); command_sha256_utf16le = DigestText $registered }
    if ($registered.Length -gt 4096 -or $registered -match '[\x00-\x1f\x7f-\x9f]') {
        $result.status = 'length_or_control'; return $result
    }
    $text = $registered.Trim()
    if ($text.StartsWith('"')) { $match = [regex]::Match($text, '^"([^"]+)"(.*)$') }
    else { $match = [regex]::Match($text, '^(.*?\.exe)(?:$| (.*))', 'IgnoreCase') }
    if (-not $match.Success) { $result.status = 'unrecognized_image'; return $result }

    $image = $match.Groups[1].Value
    foreach ($alias in @(
        @{ name = '%ProgramFiles%'; path = $env:ProgramW6432 }
        @{ name = '%ProgramW6432%'; path = $env:ProgramW6432 }
        @{ name = '%ProgramFiles(x86)%'; path = [Environment]::GetFolderPath('ProgramFilesX86') }
    )) {
        $folder = $alias.path
        if (-not $folder -and $alias.name -eq '%ProgramFiles%') { $folder = [Environment]::GetFolderPath('ProgramFiles') }
        if ($folder -and $image.StartsWith(($alias.name + '\'), [StringComparison]::OrdinalIgnoreCase)) {
            $image = $folder + $image.Substring($alias.name.Length)
            break
        }
    }
    $tail = $match.Groups[2].Value
    $flags = @([regex]::Matches($tail, '(?:"[^"]*"|[^\s"])+') | ForEach-Object { $_.Value.Trim('"') } |
        Where-Object { $reportableFlags -contains $_ } | Sort-Object -Unique)
    $result.status = 'inspected'
    $result.image = if ($image -match '^[A-Za-z]:\\' -and $image -match '(?i)\.exe$') { $image } else { '[non-local or unsupported image]' }
    $result.recognized_flags = $flags
    $result.recognized_quiet_flags = @($flags | Where-Object { $quietFlags -contains $_ })
    $result.argument_shape_requires_review = $tail -match '["\\]'
    $result.image_inspection = if ($result.image -ne '[non-local or unsupported image]') { InspectImage $image }
    return $result
}

function InspectImage([string]$Image) {
    $result = [ordered]@{ absolute_path = $Image; normalized = $false; under_program_files = $false; ancestors = @(); file = $null }
    try {
        $normalized = [IO.Path]::GetFullPath($Image)
        $result.normalized = [string]::Equals($normalized,$Image,[StringComparison]::Ordinal)
        $directory = @($programRoots | Where-Object { $Image.StartsWith(($_.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase) } |
            Sort-Object Length -Descending | Select-Object -First 1)
        $result.under_program_files = $directory.Count -eq 1
        $drive = [IO.DriveInfo]::new($Image.Substring(0,3))
        if ($drive.DriveType -ne [IO.DriveType]::Fixed) { $result.status = 'not_a_fixed_local_volume'; return $result }

        $parts = $normalized.Substring(3).Split('\')
        $path = $normalized.Substring(0,3)
        $started = $false
        for ($i=0; $i -lt $parts.Length; $i++) {
            $path = [IO.Path]::Combine($path,$parts[$i])
            $item = Get-Item -LiteralPath $path -Force
            $reparse = ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
            if ($reparse) {
                $result.ancestors += [ordered]@{ path = $path; attributes = [string]$item.Attributes; reparse = $true }
                $result.status = 'stopped_at_reparse_point'
                return $result
            }
            if ($result.under_program_files -and $path -eq $directory[0]) { $started = $true }
            if ($started -or $i -eq $parts.Length - 1) {
                $node = [ordered]@{ path = $path; attributes = [string]$item.Attributes; reparse = $false }
                try { $node.acl = InspectAcl (Get-Acl -LiteralPath $path) $fileWrite $false }
                catch { $node.acl = [ordered]@{ status = 'unreadable'; error = ErrorSummary $_ } }
                $result.ancestors += $node
            }
        }
        if ($item -isnot [IO.FileInfo]) { $result.status = 'not_a_file'; return $result }
        $result.file = [ordered]@{
            length = $item.Length; product = $item.VersionInfo.ProductName; original_filename = $item.VersionInfo.OriginalFilename
            sha256 = if ($item.Length -le 256MB) { (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
        }
        $result.status = 'read'
    } catch { $result.status = [string]$_.CategoryInfo.Category; $result.error = ErrorSummary $_ }
    return $result
}

$registrations = [Collections.Generic.List[object]]::new()
$roots = [Collections.Generic.List[object]]::new()
$targetRows = [Collections.Generic.List[object]]::new()

function ScanRoot($Base, [string]$View, [string]$Path, [string]$OwnerSid, [string]$Source) {
    $row = [ordered]@{ source = $Source; owner_sid = $OwnerSid; registry_view = $View; path = $Path; status = 'absent' }
    $roots.Add($row)
    try { $root = $Base.OpenSubKey($Path) }
    catch { $row.status = 'unreadable'; $row.error = ErrorSummary $_; return }
    if ($null -eq $root) { return }
    try {
        $keys = @($root.GetSubKeyNames())
        $row.status = 'read'
        $row.key_count = $keys.Count
        $row.target_product_count = 0
        $row.unreadable_key_count = 0
        foreach ($name in $keys) {
            $key = $null
            try {
                $key = $root.OpenSubKey($name)
                if ($null -eq $key) { $row.unreadable_key_count++; continue }
                $display = $key.GetValue('DisplayName')
                $publisher = $key.GetValue('Publisher')
                $registration = [ordered]@{
                    source = $Source; owner_sid = $OwnerSid; registry_view = $View; path = $Path; key = $name
                    display_name = $display; display_version = $key.GetValue('DisplayVersion'); publisher = $publisher
                    windows_installer = $key.GetValue('WindowsInstaller'); system_component = $key.GetValue('SystemComponent')
                }
                if ($display) { $registrations.Add($registration) }
                if (("$name $display" -notmatch $targetPattern) -and -not
                    ($publisher -match '^Google LLC$|^Google Inc\.?$' -and $display -match '(?i)\bChrome\b')) { continue }
                $row.target_product_count++
                if (-not $row.Contains('root_acl')) { $row.root_acl = ReadRegistryAcl $root }
                $registration.no_remove = $key.GetValue('NoRemove')
                $registration.parent_key_name = $key.GetValue('ParentKeyName')
                $registration.release_type = $key.GetValue('ReleaseType')
                $registration.key_name_allowed_by_agent = $name.Length -le 200 -and $name -notin '.','..' -and $name -notmatch '[\\/\p{Cc}]'
                $registration.entry_acl = ReadRegistryAcl $key
                $registration.quiet = ReadRegisteredCommand $key 'QuietUninstallString'
                $registration.uninstall = ReadRegisteredCommand $key 'UninstallString'
                $targetRows.Add($registration)
            } catch {
                $row.unreadable_key_count++
                if ($name -match $targetPattern) {
                    $targetRows.Add([ordered]@{ source=$Source; owner_sid=$OwnerSid; registry_view=$View; path=$Path; key=$name; status='read_error'; error=ErrorSummary $_ })
                }
            } finally { if ($null -ne $key) { $key.Dispose() } }
        }
    } catch { $row.status = 'query_error'; $row.error = ErrorSummary $_ }
    finally { $root.Dispose() }
}

function ScanPolicyNode($Key, [int]$Depth, [ref]$Remaining, $MatchesByLabel, $PolicyHits, $Stats) {
    if ($Depth -gt 8 -or --$Remaining.Value -lt 0) { $Stats.status = 'bounded'; return }
    $leaf = $Key.Name.Substring($Key.Name.LastIndexOf('\') + 1)
    if ($MatchesByLabel.ContainsKey($leaf)) { $PolicyHits.Add([ordered]@{ label=$leaf; key=$Key.Name; match='key_name' }) }
    foreach ($name in $Key.GetValueNames()) {
        $value = $Key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($value -is [string] -and $MatchesByLabel.ContainsKey($value)) {
            $PolicyHits.Add([ordered]@{ label=$value; key=$Key.Name; match='value'; value_name=$name })
        }
    }
    foreach ($name in $Key.GetSubKeyNames()) {
        if ($Stats.status -eq 'bounded') { break }
        $child = $Key.OpenSubKey($name)
        if ($null -eq $child) { $Stats.status='partial'; continue }
        try { ScanPolicyNode $child ($Depth + 1) $Remaining $MatchesByLabel $PolicyHits $Stats }
        finally { $child.Dispose() }
    }
}

$profilePattern = '^S-1-(?:5-21|12-1)(?:-[0-9]+)+$'
foreach ($view in $views) {
    foreach ($hive in 'LocalMachine','Users') {
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]$hive,[Microsoft.Win32.RegistryView]$view)
            try {
                if ($hive -eq 'LocalMachine') { ScanRoot $base $view $uninstall '' 'hklm'; continue }
                foreach ($sid in @($base.GetSubKeyNames() | Where-Object { $_ -match $profilePattern })) {
                    ScanRoot $base $view "$sid\$uninstall" $sid 'hku'
                    if ($view -eq 'Registry64') {
                        ScanRoot $base $view "$sid\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall" $sid 'hku_explicit_wow32'
                    }
                }
            } finally { $base.Dispose() }
        } catch { $roots.Add([ordered]@{ source=$hive; registry_view=$view; status='query_error'; error=ErrorSummary $_ }) }
    }
}

$policyLabels = @{}
foreach ($entry in $targetRows) { foreach ($label in $entry.key,$entry['display_name']) { if ($label) { $policyLabels[[string]$label] = $true } } }
$policy = @(
    foreach ($view in $views) {
        $stats = [ordered]@{ registry_view = $view; status = 'absent'; matches = @() }
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]$view)
            try {
                $key = $base.OpenSubKey($policyPath)
                if ($null -ne $key) {
                    try {
                        $stats.status = 'read'
                        $remaining = 2048
                        $hits = [Collections.Generic.List[object]]::new()
                        ScanPolicyNode $key 0 ([ref]$remaining) $policyLabels $hits $stats
                        $stats.matches = $hits.ToArray()
                    } finally { $key.Dispose() }
                }
            } finally { $base.Dispose() }
        } catch { $stats.status = 'unreadable'; $stats.error = ErrorSummary $_ }
        $stats
    }
)

$profiles = [ordered]@{ status='read'; rows=@() }
try {
    $profiles.rows = @(Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } |
        Select-Object SID, Loaded)
} catch { $profiles.status='unavailable'; $profiles.error=ErrorSummary $_ }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $actorSid = $identity.User.Value
    $isAdmin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} finally { $identity.Dispose() }

$appx = [ordered]@{ status='unavailable'; elapsed_ms=$null; packages=@(); failed_stage='module' }
$timer = [Diagnostics.Stopwatch]::StartNew()
try {
    $module = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\Modules\Appx\Appx.psd1'
    $appx.module_exists = Test-Path -LiteralPath $module -PathType Leaf
    Import-Module -Name $module -Scope Local -ErrorAction Stop
    $appx.failed_stage = 'query'
    $packages = @(Appx\Get-AppxPackage -AllUsers -PackageTypeFilter Main -ErrorAction Stop)
    $appx.failed_stage = 'map'
    $appx.packages = @(
        foreach ($pkg in $packages) {
            $users = @(
                foreach ($user in @($pkg.PackageUserInformation)) {
                    if ($null -eq $user) { continue }
                    $sid = [string]$user.UserSecurityId
                    [ordered]@{ sid = $sid; install_state = [string]$user.InstallState; sid_matches_agent_filter = $sid -match $profilePattern }
                }
            )
            [ordered]@{
                name=$pkg.Name; version=[string]$pkg.Version; architecture=[string]$pkg.Architecture; full_name=$pkg.PackageFullName
                family_name=$pkg.PackageFamilyName; signature_kind=[string]$pkg.SignatureKind; users=$users
            }
        }
    )
    $appx.status='read'
    $appx.failed_stage=$null
    $appx.main_packages_count = $packages.Count
    $appx.installed_owner_pairs = @($appx.packages | ForEach-Object { $_.users } | Where-Object install_state -eq 'Installed').Count
    $appx.agent_matching_pairs_before_limit = @($appx.packages | ForEach-Object { $_.users } |
        Where-Object { $_.install_state -eq 'Installed' -and $_.sid_matches_agent_filter }).Count
} catch { $appx.error = ErrorSummary $_ }
finally {
    $timer.Stop()
    $appx.elapsed_ms = $timer.ElapsedMilliseconds
    $appx.over_agent_timeout_ms = $appx.elapsed_ms -ge 8000
}

$agent = [ordered]@{ status='absent' }
try {
    $service = Get-CimInstance Win32_Service -Filter "Name='YESDeskAgent'"
    if ($null -ne $service) {
        $agent = [ordered]@{ status='read'; state=$service.State; service_account=$service.StartName; service_pid=$service.ProcessId }
        if ($service.PathName -match '^\s*"([^"]+)"|^\s*([A-Za-z]:\\.*?\.exe)(?:\s|$)') {
            $path = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
            if ($path -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $path -PathType Leaf)) {
                $details = InspectImage $path
                if ($null -ne $details.file) {
                    $agent.executable_version = (Get-Item -LiteralPath $path).VersionInfo.FileVersion
                    $agent.executable_sha256 = $details.file.sha256
                }
            }
        }
    }
} catch { $agent.error = ErrorSummary $_ }

$events = [ordered]@{ status='unavailable'; rows=@() }
try {
    $events.rows = @(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='YESDeskAgent';StartTime=(Get-Date).AddHours(-$Hours)} -MaxEvents 400 |
        ForEach-Object {
            $message = [string]$_.Message
            if ($message -match 'Native job id=(?<job>[0-9a-f-]{36}|-) operation=(?<op>software_[a-z_]+) stage=(?<stage>[a-z_]+) type=[\w-]+ code=(?<code>[\w-]+) windows=(?<win>[\d-]+)') {
                [ordered]@{ time=$_.TimeCreated.ToUniversalTime().ToString('o'); job=$Matches.job; operation=$Matches.op; stage=$Matches.stage; code=$Matches.code; windows=$Matches.win }
            } elseif ($message -match 'Monitoring report failed \(HTTP (?<status>[0-9]{3})\)') {
                [ordered]@{ time=$_.TimeCreated.ToUniversalTime().ToString('o'); operation='monitoring'; http_status=$Matches.status }
            } elseif ($message -match 'Monitoring report failed \((?<type>[A-Za-z][A-Za-z0-9]*Exception)\)') {
                [ordered]@{ time=$_.TimeCreated.ToUniversalTime().ToString('o'); operation='monitoring'; exception_type=$Matches.type }
            }
        } | Select-Object -First 120)
    $events.status='read'
} catch { $events.error = ErrorSummary $_ }

[ordered]@{
    collector_version=1; computer=$env:COMPUTERNAME; utc=[DateTime]::UtcNow.ToString('o')
    windows_version=[Environment]::OSVersion.Version.ToString(); ps_version=$PSVersionTable.PSVersion.ToString()
    process_64_bit=[Environment]::Is64BitProcess; elevated_admin_current_token=$isAdmin
    collector_user_sid=$actorSid; settings_owner_sid=$SettingsOwnerSid; agent=$agent
    profiles=$profiles; registry_roots=$roots.ToArray()
    registry_inventory=@($registrations | ForEach-Object {
        [ordered]@{ source=$_.source; owner_sid=$_.owner_sid; registry_view=$_.registry_view; path=$_.path; key=$_.key
            display_name=$_.display_name; display_version=$_.display_version; publisher=$_.publisher
            windows_installer=$_.windows_installer; system_component=$_.system_component }
    })
    target_products=$targetRows.ToArray(); local_gpsi_policy=$policy; appx=$appx; events=$events
} | ConvertTo-Json -Depth 16
