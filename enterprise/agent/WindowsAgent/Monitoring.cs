using Microsoft.Win32;
using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Management;
using System.Net.NetworkInformation;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;

internal static class Monitoring
{
    internal static object Collect(Guid machineGuid, long ramBytes, string manufacturer,
        object usageEvents, bool scanPrograms, JsonSerializerOptions json, bool nativeMetrics, bool programSizes, bool expandedPrograms)
    {
        var uptimeSeconds = Environment.TickCount64 / 1000;
        var os = Read(() => Wmi("SELECT FreePhysicalMemory,LastBootUpTime FROM Win32_OperatingSystem",
            "FreePhysicalMemory", "LastBootUpTime").FirstOrDefault());
        var ramUsed = long.TryParse(os?[0], out var freeKiB) && freeKiB >= 0 && freeKiB <= ramBytes / 1024
            ? (long?)(ramBytes - freeKiB * 1024) : null;
        var bootedAt = Read(() => os is not null && !string.IsNullOrEmpty(os[1])
            ? (DateTimeOffset?)ManagementDateTimeConverter.ToDateTime(os[1]) : null)
            ?? DateTimeOffset.UtcNow.AddSeconds(-uptimeSeconds);
        var cpu = Read(() => Wmi("SELECT PercentProcessorTime FROM Win32_PerfFormattedData_PerfOS_Processor WHERE Name='_Total'",
            "PercentProcessorTime").FirstOrDefault()?[0]);
        var programs = scanPrograms ? Read(() => InstalledPrograms(programSizes, expandedPrograms)) : null;
        var additionalPrograms = scanPrograms && expandedPrograms
            ? Read(AdditionalPrograms) : null;
        return new
        {
            MachineGuid = machineGuid,
            CpuPercent = int.TryParse(cpu, out var percent) ? (int?)Math.Clamp(percent, 0, 100) : null,
            RamUsedBytes = ramUsed,
            UptimeSeconds = uptimeSeconds,
            BootedAt = bootedAt,
            Manufacturer = Text(manufacturer),
            SerialNumber = Read(() => Text(Wmi("SELECT SerialNumber FROM Win32_BIOS", "SerialNumber")
                .FirstOrDefault()?[0])),
            Gpus = Read(() => Wmi("SELECT Name FROM Win32_VideoController", "Name")
                .Select(row => Text(row[0])).OfType<string>().Distinct().Take(32).ToArray()) ?? [],
            MacAddresses = Read(() => NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Select(adapter => adapter.GetPhysicalAddress().GetAddressBytes())
                .Where(bytes => bytes.Length == 6)
                .Select(bytes => string.Join(":", bytes.Select(value => value.ToString("X2"))))
                .Distinct().Take(64).ToArray()) ?? [],
            NetworkInterfaces = nativeMetrics ? Read(() => NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Take(32).Select(adapter =>
                {
                    var mac = adapter.GetPhysicalAddress().GetAddressBytes();
                    return new
                    {
                        Name = Text(adapter.Name, 128) ?? "",
                        Up = adapter.OperationalStatus == OperationalStatus.Up,
                        Mac = mac.Length == 6 ? string.Join(":", mac.Select(value => value.ToString("X2"))) : null,
                        Addresses = adapter.GetIPProperties().UnicastAddresses.Take(16)
                            .Select(address => address.Address.ToString()).ToArray(),
                    };
                }).ToArray()) : null,
            ClientVersion = Text(programs?.FirstOrDefault(program => program is
                { Name: "YES Desk", Publisher: "YES iTech" })?.Version, 40),
            Disks = DriveInfo.GetDrives().Where(disk => disk.DriveType == DriveType.Fixed)
                .Select(disk => Read(() => disk.IsReady
                    ? new { Name = disk.Name, Bytes = disk.TotalSize, FreeBytes = disk.TotalFreeSpace }
                    : null))
                .OfType<object>().Take(32).ToArray(),
            SoftwareScanned = programs is not null,
            SoftwareIdentityVersion = programs is not null ? (int?)1 : null,
            Programs = BoundedPrograms(programs, json, out var truncated),
            ProgramsTruncated = truncated,
            AdditionalPrograms = BoundedPrograms(additionalPrograms, json, out var additionalTruncated),
            AdditionalProgramsTruncated = additionalTruncated,
            UsageEvents = usageEvents,
        };
    }

    internal sealed record ProgramEntry(string Name, string? Version, string? Publisher,
        string? InstalledOn, string? RegistryView, Guid? ProductCode,
        [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        long? EstimatedBytes,
        string? InstallerType = null, string? UserSid = null, string? PackageName = null,
        [property: System.Text.Json.Serialization.JsonIgnore] string? RegistrationIdentity = null);

    private static ProgramEntry[]? BoundedPrograms(ProgramEntry[]? programs, JsonSerializerOptions json,
        out bool truncated)
    {
        truncated = false;
        if (programs is null) return null;
        var result = new List<ProgramEntry>();
        var remaining = 512 * 1024;
        foreach (var program in programs)
        {
            remaining -= JsonSerializer.SerializeToUtf8Bytes(program, json).Length + 1;
            if (remaining <= 0 || result.Count == 2048)
            {
                truncated = true;
                break;
            }
            result.Add(program);
        }
        return result.ToArray();
    }

    private const string UninstallTree = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private static ProgramEntry[] InstalledPrograms(bool programSizes, bool expandedPrograms)
    {
        var entries = new List<ProgramEntry>();
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            ReadProgramKey(machine, UninstallTree, view, null, entries, programSizes, expandedPrograms);
        }
        // Keep the existing machine-inventory identity rules for deployment confirmation.
        return entries.DistinctBy(entry => (entry.ProductCode, entry.RegistrationIdentity,
                entry.Name.ToUpperInvariant(), entry.Version, entry.Publisher))
            .OrderBy(entry => entry.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static void ReadProgramKey(RegistryKey hive, string path, RegistryView view, string? sid,
        List<ProgramEntry> entries, bool programSizes, bool expandedPrograms)
    {
        using var root = Read(() => hive.OpenSubKey(path));
        if (root is null) return;
        foreach (var key in Read(root.GetSubKeyNames) ?? [])
        {
            var entry = Read(() =>
            {
                using var program = root.OpenSubKey(key);
                if (program is null || program.GetValue("SystemComponent") is 1) return null;
                var name = Text(program.GetValue("DisplayName") as string);
                if (name is null) return null;
                var date = program.GetValue("InstallDate") as string;
                var msi = Guid.TryParse(key, out var productCode) && productCode != Guid.Empty &&
                    (program.GetValue("WindowsInstaller") is 1 ||
                     sid is null && NativeOperations.IsInstalledMachineMsi(productCode));
                var command = program.GetValue("QuietUninstallString", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string
                    ?? program.GetValue("UninstallString", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                var registration = msi ? null : key.ToUpperInvariant() + ":" +
                    (command is null ? view.ToString() : Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(command))));
                return new ProgramEntry(name, Text(program.GetValue("DisplayVersion") as string),
                    Text(program.GetValue("Publisher") as string),
                    DateOnly.TryParseExact(date, "yyyyMMdd", CultureInfo.InvariantCulture,
                        DateTimeStyles.None, out var installed)
                        ? installed.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : null,
                    view == RegistryView.Registry64 ? "64" : "32",
                    msi ? productCode : null,
                    programSizes && program.GetValue("EstimatedSize") is int kib && kib >= 0
                        ? kib * 1024L : null,
                    expandedPrograms ? msi ? "msi" : command is not null ? "exe" : null : null, sid,
                    RegistrationIdentity: registration);
            });
            if (entry is not null) entries.Add(entry);
        }
    }

    private static ProgramEntry[] AdditionalPrograms()
    {
        var entries = new List<ProgramEntry>();
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, view);
            foreach (var account in (Read(users.GetSubKeyNames) ?? []).Where(ValidProfileSid))
            {
                ReadProgramKey(users, account + @"\" + UninstallTree, view, account, entries, true, true);
                if (view == RegistryView.Registry64)
                    ReadProgramKey(users, account + @"\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                        RegistryView.Registry32, account, entries, true, true);
            }
        }
        entries.AddRange(Read(() => ReadPackagedApplications(checkProvisioning: false)) ?? []);
        // Per-user registrations are often mirrored in both views. Keep separate owners and versions.
        return entries.DistinctBy(entry => (entry.UserSid, entry.PackageName, entry.ProductCode,
                entry.Name.ToUpperInvariant(), entry.Version, entry.Publisher, entry.InstallerType, entry.RegistrationIdentity))
            .OrderBy(entry => entry.Name, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static bool ValidProfileSid(string? value)
    {
        if (value is not { Length: > 0 and <= 184 } ||
            !(value.StartsWith("S-1-5-21-", StringComparison.Ordinal) ||
              value.StartsWith("S-1-12-1-", StringComparison.Ordinal))) return false;
        return value[2..].All(ch => char.IsAsciiDigit(ch) || ch == '-') &&
            !value.Contains("--", StringComparison.Ordinal) && char.IsAsciiDigit(value[^1]);
    }

    internal static ProgramEntry[] RemovableStorePackages()
    {
        // Device-wide MDM assignment cannot safely be inferred from user package state.
        return Read(() =>
        {
            using var mdm = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Provisioning\OMADM\Accounts");
            return mdm is not null && mdm.SubKeyCount != 0
                ? [] : ReadPackagedApplications(checkProvisioning: true);
        }) ?? [];
    }

    private static ProgramEntry[] ReadPackagedApplications(bool checkProvisioning)
    {
        // A fixed inbox cmdlet returns identities only. No package content or
        // uninstall command is evaluated, and the query is bounded by time and rows.
        const string script = """
            $ErrorActionPreference = 'Stop'
            [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
            Import-Module (Join-Path $PSHOME 'Modules/Appx/Appx.psd1')
            if ($checkProvisioning) {
              Import-Module (Join-Path $PSHOME 'Modules/Dism/Dism.psd1')
              $provisioned = @(Dism\Get-AppxProvisionedPackage -Online | ForEach-Object DisplayName)
            }
            $packages = @(Appx\Get-AppxPackage -AllUsers -PackageTypeFilter Main |
              ForEach-Object {
                $package = $_
                if ($checkProvisioning -and
                    ($package.NonRemovable -ne $false -or [string]$package.SignatureKind -ne 'Store' -or
                     $package.IsFramework -or $package.IsResourcePackage -or $package.Name -in $provisioned)) {
                  return
                }
                foreach ($user in $package.PackageUserInformation) {
                  if ([string]$user.InstallState -eq 'Installed') {
                    [pscustomobject]@{
                      name = [string]$package.Name; version = [string]$package.Version
                      publisher = [string]$package.Publisher; architecture = [string]$package.Architecture
                      sid = [string]$user.UserSecurityId; package = [string]$package.PackageFullName
                    }
                  }
                }
              } | Select-Object -First 2048)
            ConvertTo-Json -InputObject $packages -Compress
            """;
        var startInfo = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,
            "WindowsPowerShell", "v1.0", "powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(
                (checkProvisioning ? "$checkProvisioning = $true\n" : "$checkProvisioning = $false\n") + script)) })
            startInfo.ArgumentList.Add(argument);
        using var child = Process.Start(startInfo);
        if (child is null) return [];
        var output = child.StandardOutput.ReadToEndAsync();
        var errors = child.StandardError.ReadToEndAsync();
        if (!child.WaitForExit(8_000))
        {
            child.Kill();
            return [];
        }
        if (child.ExitCode != 0 || !Task.WaitAll([output, errors], 1000)) return [];
        var text = output.GetAwaiter().GetResult().TrimStart('\uFEFF');
        if (text.Length == 0) return [];
        using var document = JsonDocument.Parse(text);
        var packages = document.RootElement.ValueKind == JsonValueKind.Array
            ? document.RootElement.EnumerateArray().ToArray() : [document.RootElement];
        var entries = new List<ProgramEntry>();
        foreach (var item in packages)
        {
            var name = Text(item.GetProperty("name").GetString());
            var sid = item.GetProperty("sid").GetString();
            var package = Text(item.GetProperty("package").GetString());
            if (name is null || !ValidProfileSid(sid) || package is null) continue;
            entries.Add(new ProgramEntry(name, Text(item.GetProperty("version").GetString()),
                Text(item.GetProperty("publisher").GetString()), null,
                item.GetProperty("architecture").GetString() switch
                {
                    "X86" or "Arm" => "32",
                    "X64" or "Arm64" => "64",
                    _ => null,
                },
                null, null, "appx", sid, package));
        }
        return entries.ToArray();
    }

    private static IEnumerable<string[]> Wmi(string query, params string[] fields)
    {
        using var search = new ManagementObjectSearcher(query) { Options = { Timeout = TimeSpan.FromSeconds(5) } };
        using var rows = search.Get();
        foreach (ManagementBaseObject row in rows)
            using (row) yield return fields.Select(field => Convert.ToString(row[field]) ?? "").ToArray();
    }

    private static string? Text(string? value, int limit = 256)
    {
        value = value?.Trim();
        if (string.IsNullOrEmpty(value)) return null;
        return value.Length > limit ? value[..limit] : value;
    }

    private static T? Read<T>(Func<T?> read)
    {
        try { return read(); }
        catch (Exception error) when (error is ManagementException or IOException or
            UnauthorizedAccessException or SecurityException or ArgumentException or
            JsonException or System.ComponentModel.Win32Exception or InvalidOperationException or
            System.Runtime.InteropServices.COMException or NetworkInformationException)
        {
            return default;
        }
    }
}
