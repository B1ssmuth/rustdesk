using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;

static partial class NativeOperations
{
    private const string RemovalPolicy = @"SOFTWARE\Policies\YES Apart\YES Desk\SoftwareRemoval";
    private const string UninstallRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string AppManagement = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\AppMgmt";
    private static Process? pendingInstaller;

    private sealed record RemovalProduct(string Target, string Name, string Version, string Publisher,
        string Kind, Guid? ProductCode, RegistryView View, string Key, string? Executable,
        string[] Arguments, string? Sha256);

    private static RegistryKey? ProductKey(RegistryView view, string key)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
        return machine.OpenSubKey(UninstallRoot + "\\" + key);
    }

    private static bool SafeRegistryName(string? key) =>
        key is { Length: > 0 and <= 200 } && !key.Contains('\\') && !key.Contains('/') &&
        !key.Any(char.IsControl) && key is not ("." or "..");

    private static IList<RemovalProduct> ReadRemovalPolicy()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var rules = machine.OpenSubKey(RemovalPolicy);
        var products = new List<RemovalProduct>();
        if (rules is null) return products;
        foreach (var id in rules.GetSubKeyNames().Take(128))
        {
            if (!Guid.TryParseExact(id, "D", out _)) continue;
            using var rule = rules.OpenSubKey(id);
            if (rule is null || rule.GetValue("ConfirmedNonGpsi") is not 1) continue;
            var view = rule.GetValue("RegistryView") switch
            {
                32 => RegistryView.Registry32,
                64 => RegistryView.Registry64,
                _ => RegistryView.Default,
            };
            var key = rule.GetValue("UninstallKey") as string;
            if (view == RegistryView.Default || !SafeRegistryName(key)) continue;
            using var entry = ProductKey(view, key!);
            if (entry is null || entry.GetValue("SystemComponent") is 1 ||
                entry.GetValue("ParentKeyName") is string { Length: > 0 } ||
                entry.GetValue("ReleaseType") is string { Length: > 0 } ||
                entry.GetValue("NoRemove") is 1) continue;
            var name = entry.GetValue("DisplayName") as string;
            var version = entry.GetValue("DisplayVersion") as string;
            var publisher = entry.GetValue("Publisher") as string;
            if (name is not { Length: > 0 and <= 256 } || version is not { Length: > 0 and <= 128 } ||
                publisher is not { Length: > 0 and <= 256 } ||
                name != rule.GetValue("Name") as string || version != rule.GetValue("Version") as string ||
                publisher != rule.GetValue("Publisher") as string ||
                YesDeskBinary.IsMatch(name) || YesDeskBinary.IsMatch(publisher) ||
                SecurityService.IsMatch(name) || SecurityService.IsMatch(publisher)) continue;
            if (rule.GetValue("Installer") is not string kind) continue;
            Guid? productCode = Guid.TryParse(key, out var guid) && guid != Guid.Empty ? guid : null;
            string? executable = null, sha256 = null;
            string[] arguments = [];
            if (kind == "msi")
            {
                if (entry.GetValue("WindowsInstaller") is not 1 || productCode is null ||
                    MsiQueryProductState(productCode.Value.ToString("B")) != 5) continue;
            }
            else if (kind == "exe")
            {
                if (entry.GetValue("WindowsInstaller") is 1) continue;
                executable = rule.GetValue("Executable") as string;
                sha256 = rule.GetValue("Sha256") as string;
                arguments = rule.GetValue("Arguments") as string[] ?? [];
                var quiet = rule.GetValue("RegistryQuietCommand") as string;
                if (quiet is not { Length: > 0 and <= 4096 } || sha256 is not { Length: 64 } ||
                    !sha256.All(char.IsAsciiHexDigit) || executable is null || !AllowedUninstallerPath(executable) ||
                    arguments.Length > 20 || arguments.Any(value => value.Length > 256 || value.Any(char.IsControl)) ||
                    !string.Equals(quiet, entry.GetValue("QuietUninstallString", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string,
                        StringComparison.Ordinal) || !SameQuietCommand(quiet, executable, arguments)) continue;
            }
            else continue;
            if (GpsiProduct(machine, key!, productCode, name)) continue;
            var target = Fingerprint([id, view.ToString(), key, name, version, publisher, kind,
                executable, sha256, .. arguments]);
            products.Add(new(target, name, version, publisher, kind, productCode, view, key!, executable, arguments, sha256));
        }
        // Two approved policies for one installed identity are ambiguous.
        return products.GroupBy(product => (product.View, product.Key.ToUpperInvariant()))
            .Where(group => group.Count() == 1).Select(group => group.Single()).ToArray();
    }

    private static bool GpsiProduct(RegistryKey machine, string uninstallKey, Guid? productCode, string name)
    {
        using var root = machine.OpenSubKey(AppManagement);
        if (root is null) return false;
        int remaining = 2048;
        return InApplicationPolicy(root, uninstallKey, productCode, name, 0, ref remaining);
    }

    private static bool InApplicationPolicy(RegistryKey key, string uninstallKey, Guid? productCode,
        string name, int depth, ref int remaining)
    {
        if (depth > 8 || --remaining < 0) return true;
        var leaf = key.Name[(key.Name.LastIndexOf('\\') + 1)..];
        if (string.Equals(leaf, uninstallKey, StringComparison.OrdinalIgnoreCase) ||
            productCode is not null && Guid.TryParse(leaf, out var guid) && guid == productCode) return true;
        foreach (var value in key.GetValueNames())
        {
            if (key.GetValue(value, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string text) continue;
            if (string.Equals(text, uninstallKey, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(text, name, StringComparison.OrdinalIgnoreCase) ||
                productCode is not null && Guid.TryParse(text, out var code) && code == productCode) return true;
        }
        foreach (var childName in key.GetSubKeyNames())
        {
            using var child = key.OpenSubKey(childName);
            if (child is null || InApplicationPolicy(child, uninstallKey, productCode, name, depth + 1, ref remaining))
                return true;
        }
        return false;
    }

    private static bool SameQuietCommand(string command, string executable, string[] arguments)
    {
        if (command.Any(char.IsControl) || command != command.Trim()) return false;
        var argv = CommandLineToArgv(command, out var length);
        if (argv == IntPtr.Zero) return false;
        try
        {
            if (length != arguments.Length + 1 ||
                !string.Equals(Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv)), executable,
                    StringComparison.OrdinalIgnoreCase)) return false;
            for (var index = 0; index < arguments.Length; index++)
                if (Marshal.PtrToStringUni(Marshal.ReadIntPtr(argv, (index + 1) * IntPtr.Size)) != arguments[index])
                    return false;
            return true;
        }
        finally { LocalFree(argv); }
    }

    private static bool AllowedUninstallerPath(string path)
    {
        if (!Path.IsPathFullyQualified(path) || path.Length > 512 || Path.GetFullPath(path) != path ||
            ProtectedFile(path) || !Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase))
            return false;
        var root = new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
            .Select(Environment.GetFolderPath).Where(folder => folder.Length != 0)
            .FirstOrDefault(folder => path.StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));
        if (root is null) return false;
        for (var entry = path; entry is not null; entry = Path.GetDirectoryName(entry))
        {
            FileSystemInfo file = entry == path ? new FileInfo(entry) : new DirectoryInfo(entry);
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) return false;
            var acl = file switch
            {
                FileInfo info => (FileSystemSecurity)info.GetAccessControl(),
                DirectoryInfo info => info.GetAccessControl(),
                _ => throw new InvalidOperationException(),
            };
            if (!TrustedWriter(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)) return false;
            var unsafeRights = FileSystemRights.WriteData | FileSystemRights.AppendData |
                FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes |
                FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
                .Any(rule => rule.AccessControlType == AccessControlType.Allow &&
                    !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
                    (rule.FileSystemRights & unsafeRights) != 0 &&
                    !TrustedWriter(rule.IdentityReference as SecurityIdentifier))) return false;
            if (entry.Equals(root, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static bool TrustedWriter(SecurityIdentifier? sid) =>
        sid is not null && (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
            sid.Value == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    [DllImport("shell32.dll", EntryPoint = "CommandLineToArgvW", CharSet = CharSet.Unicode)]
    private static extern IntPtr CommandLineToArgv(string command, out int argc);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr address);

    private static object RemovalCandidates(JsonElement _) => new
    {
        rows = ReadRemovalPolicy().Select(product => new
        {
            product.Target, product.Name, product.Version, product.Publisher, product.Kind, product.ProductCode,
        }).ToArray(),
    };

    private static object RemoveSoftware(JsonElement args, long expires)
    {
        var target = Target(args);
        if (pendingInstaller is not null)
        {
            if (!pendingInstaller.HasExited) throw new NativeFailure("installer_busy");
            pendingInstaller.Dispose();
            pendingInstaller = null;
        }
        var product = ReadRemovalPolicy().SingleOrDefault(item => item.Target == target)
            ?? throw new NativeFailure("software_policy");
        using var pinned = product.Executable is null ? null :
            new FileStream(product.Executable, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (pinned is not null && (pinned.Length > 256L * 1024 * 1024 ||
            !string.Equals(Convert.ToHexString(SHA256.HashData(pinned)), product.Sha256,
                StringComparison.OrdinalIgnoreCase))) throw new NativeFailure("software_policy");
        EnsureJobCurrent(expires);
        var application = product.Executable ?? Path.Combine(Environment.SystemDirectory, "msiexec.exe");
        var arguments = product.Kind == "msi"
            ? new[] { "/x", product.ProductCode!.Value.ToString("B"), "/qn", "/norestart", "REBOOT=ReallySuppress" }
            : product.Arguments;
        var start = new ProcessStartInfo(application)
        {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory,
        };
        foreach (var argument in arguments) start.ArgumentList.Add(argument);
        var installer = Process.Start(start) ?? throw new NativeFailure("operation_failed");
        pinned?.Dispose();
        pendingInstaller = installer;
        var exited = installer.WaitForExit(120_000);
        var code = exited ? installer.ExitCode : (int?)null;
        if (exited)
        {
            pendingInstaller = null;
            installer.Dispose();
        }
        var removed = exited && Confirm(() => RemovalObserved(product));
        return new
        {
            removed, exit_code = code, timed_out = !exited,
            reboot_required = code is 3010 or 1641,
        };
    }

    private static bool RemovalObserved(RemovalProduct product)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var entry = ProductKey(view, product.Key);
            if (entry is not null) return false;
        }
        return product.Kind != "msi" || MsiQueryProductState(product.ProductCode!.Value.ToString("B")) is -1 or 2;
    }

    [DllImport("msi.dll", EntryPoint = "MsiQueryProductStateW", CharSet = CharSet.Unicode)]
    private static extern int MsiQueryProductState(string product);
}
