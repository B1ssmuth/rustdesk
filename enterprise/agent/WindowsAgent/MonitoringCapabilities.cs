using System.Text.Json;

// Snapshot of the protocol advertised by this Management response. Missing flags
// must stay off so that a newer Agent can report to an older Management server.
internal readonly record struct MonitoringCapabilities(
    bool SoftwareIdentity, bool InstallerEvents, bool NativeMetrics, bool ProgramSizes,
    bool ExpandedPrograms, bool AdditionalStatus, bool AppxDisplay)
{
    internal static MonitoringCapabilities Read(JsonElement response)
    {
        bool Flag(string key) => response.TryGetProperty(key, out var item)
            && item.ValueKind == JsonValueKind.True;
        bool VersionOne(string key) => response.TryGetProperty(key, out var item)
            && item.ValueKind == JsonValueKind.Number && item.TryGetInt32(out var version) && version == 1;
        return new(
            SoftwareIdentity: VersionOne("software_identity_version"),
            InstallerEvents: Flag("software_installer_events"),
            NativeMetrics: VersionOne("native_windows_version"),
            ProgramSizes: Flag("software_program_sizes"),
            ExpandedPrograms: Flag("software_expanded_inventory"),
            AdditionalStatus: Flag("software_additional_status"),
            AppxDisplay: Flag("software_appx_display"));
    }
}
