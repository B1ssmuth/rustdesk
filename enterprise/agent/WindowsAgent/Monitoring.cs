using Microsoft.Win32;
using System.Globalization;
using System.Management;
using System.Net.NetworkInformation;
using System.Security;
using System.Text.Json;

internal static class Monitoring
{
    internal static object Collect(Guid machineGuid, long ramBytes, string manufacturer,
        object usageEvents, bool scanPrograms, JsonSerializerOptions json, bool nativeMetrics, bool programSizes)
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
        var programs = scanPrograms ? Read(() => InstalledPrograms(programSizes)) : null;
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
            UsageEvents = usageEvents,
        };
    }

    private sealed record ProgramEntry(string Name, string? Version, string? Publisher,
        string? InstalledOn, string RegistryView, Guid? ProductCode,
        [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        long? EstimatedBytes);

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

    private static ProgramEntry[] InstalledPrograms(bool programSizes)
    {
        const string uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        var entries = new List<ProgramEntry>();
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var root = machine.OpenSubKey(uninstall);
            if (root is null) continue;
            foreach (var key in root.GetSubKeyNames())
            {
                var entry = Read(() =>
                {
                    using var program = root.OpenSubKey(key);
                    if (program is null || program.GetValue("SystemComponent") is 1) return null;
                    var name = Text(program.GetValue("DisplayName") as string);
                    if (name is null) return null;
                    var date = program.GetValue("InstallDate") as string;
                    return new ProgramEntry(name, Text(program.GetValue("DisplayVersion") as string),
                        Text(program.GetValue("Publisher") as string),
                        DateOnly.TryParseExact(date, "yyyyMMdd", CultureInfo.InvariantCulture,
                            DateTimeStyles.None, out var installed)
                            ? installed.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : null,
                        view == RegistryView.Registry64 ? "64" : "32",
                        Guid.TryParse(key, out var productCode) && productCode != Guid.Empty &&
                        (program.GetValue("WindowsInstaller") is 1 || NativeOperations.IsInstalledMachineMsi(productCode))
                            ? productCode : null,
                        programSizes && program.GetValue("EstimatedSize") is int kib && kib >= 0
                            ? kib * 1024L : null);
                });
                if (entry is not null) entries.Add(entry);
            }
        }
        return entries.Distinct().OrderBy(entry => entry.Name, StringComparer.OrdinalIgnoreCase).ToArray();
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
            System.Runtime.InteropServices.COMException or NetworkInformationException)
        {
            return default;
        }
    }
}
