using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

static partial class NativeOperations
{
    internal sealed record InstallPackage(string Kind, string Architecture, string Version,
        string Name, string Publisher, string Sha256, long Size, Guid? ProductCode, Guid? UpgradeCode)
    {
        internal static InstallPackage Read(JsonElement input)
        {
            Arguments(input, "kind", "architecture", "version", "name", "publisher", "sha256", "size_bytes",
                "product_code", "upgrade_code", "recipe");
            var kind = Text(input, "kind", 3);
            var architecture = Text(input, "architecture", 5);
            var version = Text(input, "version", 32);
            var name = Text(input, "name", 256);
            var publisher = Text(input, "publisher", 256);
            var sha = Text(input, "sha256", 64);
            var size = Number(input, "size_bytes", 1, 512L * 1024 * 1024) ?? throw new InvalidDataException();
            if (sha.Length != 64 || !sha.All(char.IsAsciiHexDigit) || name.Length == 0 ||
                ProtectedSoftware(name, publisher) || ParseVersion(version, kind == "msi") is null)
                throw new NativeFailure("software_policy");
            if (architecture != "x86" && architecture != RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant())
                throw new NativeFailure("installer_architecture");

            if (kind == "msi" && !input.TryGetProperty("recipe", out _) &&
                Guid.TryParseExact(Text(input, "product_code", 36), "D", out var product) &&
                product != Guid.Empty)
            {
                Guid? upgrade = null;
                if (input.TryGetProperty("upgrade_code", out var value) && value.ValueKind != JsonValueKind.Null)
                {
                    if (!Guid.TryParseExact(Text(input, "upgrade_code", 36), "D", out var identifier) ||
                        identifier == Guid.Empty) throw new NativeFailure("software_policy");
                    upgrade = identifier;
                }
                return new(kind, architecture, version, name, publisher, sha, size, product, upgrade);
            }
            if (kind == "exe" && !input.TryGetProperty("product_code", out _) &&
                !input.TryGetProperty("upgrade_code", out _) && Text(input, "recipe", 16) == "7zip" &&
                name == "7-Zip" && publisher == "Igor Pavlov")
                return new(kind, architecture, version, name, publisher, sha, size, null, null);
            throw new NativeFailure("software_policy");
        }
    }

    private static Version? ParseVersion(string? text, bool msi)
    {
        var parts = text?.Split('.') ?? [];
        if (parts.Length is < 1 or > 4 || parts.Any(part => part.Length == 0 || !part.All(char.IsAsciiDigit)))
            return null;
        return Version.TryParse(string.Join(".", parts.Take(msi ? 3 : 4)
            .Concat(Enumerable.Repeat("0", 4)).Take(msi ? 3 : 4)), out var version) ? version : null;
    }

    private static HashSet<Guid> RelatedProducts(InstallPackage package)
    {
        var codes = new HashSet<Guid> { package.ProductCode!.Value };
        if (package.UpgradeCode is null) return codes;
        var buffer = new StringBuilder(39);
        for (uint index = 0; index < 256; index++)
        {
            var status = MsiEnumRelatedProducts(package.UpgradeCode!.Value.ToString("B"), 0, index, buffer);
            if (status == 259) return codes;
            if (status != 0 || !Guid.TryParse(buffer.ToString(), out var code)) break;
            codes.Add(code);
        }
        throw new NativeFailure("software_policy");
    }

    internal static void ValidateInstall(InstallPackage package)
    {
        RequireInstallerIdle();
        var msi = package.Kind == "msi";
        var codes = msi ? RelatedProducts(package) : [];
        if (ExternallyManaged(package.ProductCode?.ToString("B") ?? "7-Zip", package.ProductCode, package.Name))
            throw new NativeFailure("software_policy");
        var version = ParseVersion(package.Version, msi)!;
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var root = machine.OpenSubKey(UninstallRoot);
            if (root is null) continue;
            foreach (var key in root.GetSubKeyNames())
            {
                if (msi && (!Guid.TryParse(key, out var guid) || !codes.Contains(guid))) continue;
                using var entry = root.OpenSubKey(key);
                if (entry is null) continue;
                var name = entry.GetValue("DisplayName") as string ?? "";
                var publisher = entry.GetValue("Publisher") as string ?? "";
                if (!msi && !IsSevenZip(name, publisher)) continue;
                if (!SafeProductEntry(entry) || ProtectedSoftware(name, publisher) || ExternallyManaged(key,
                        Guid.TryParse(key, out var product) ? product : null, name))
                    throw new NativeFailure("software_policy");
                var installed = ParseVersion(entry.GetValue("DisplayVersion") as string, msi);
                if (installed is null || installed >= version)
                    throw new NativeFailure("installer_already_current");
            }
        }
    }

    internal static object InstallSoftware(InstallPackage package, string path, long expires, out bool inProgress)
    {
        inProgress = false;
        EnsureJobCurrent(expires);
        var msi = package.Kind == "msi";
        var start = new ProcessStartInfo(msi ? Path.Combine(Environment.SystemDirectory, "msiexec.exe") : path)
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
        };
        var arguments = msi ? new[] { "/i", path, "/qn", "/norestart", "REBOOT=ReallySuppress", "ALLUSERS=1" } : ["/S"];
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        pendingInstaller = Process.Start(start) ?? throw new NativeFailure("operation_failed");
        pendingInstallerPath = path;
        inProgress = true;
        var exited = pendingInstaller.WaitForExit(300_000);
        var code = exited ? pendingInstaller.ExitCode : (int?)null;
        if (exited)
        {
            pendingInstaller.Dispose();
            pendingInstaller = null;
            pendingInstallerPath = null;
            inProgress = false;
        }
        var installed = code is 0 or 3010 or 1641 && Confirm(() => InstallationObserved(package));
        return new { installed, exit_code = code, timed_out = !exited, reboot_required = code is 3010 or 1641 };
    }

    private static bool InstallationObserved(InstallPackage package)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var root = machine.OpenSubKey(UninstallRoot);
            if (root is null) continue;
            var msi = package.Kind == "msi";
            foreach (var key in root.GetSubKeyNames())
            {
                if (msi && (!Guid.TryParse(key, out var code) || code != package.ProductCode)) continue;
                using var entry = root.OpenSubKey(key);
                if (entry is null || !msi && !IsSevenZip(entry.GetValue("DisplayName") as string ?? "",
                        entry.GetValue("Publisher") as string ?? "")) continue;
                if (ParseVersion(entry.GetValue("DisplayVersion") as string, msi) == ParseVersion(package.Version, msi))
                    return !msi || MsiQueryProductState(package.ProductCode!.Value.ToString("B")) == 5;
            }
        }
        return false;
    }

    [DllImport("msi.dll", EntryPoint = "MsiEnumRelatedProductsW", CharSet = CharSet.Unicode)]
    private static extern uint MsiEnumRelatedProducts(string upgradeCode, uint reserved, uint index, StringBuilder productCode);
}
