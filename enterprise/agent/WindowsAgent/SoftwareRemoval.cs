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
    private static string? pendingInstallerPath;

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

    private static IList<RemovalProduct> ReadLegacyRemovalPolicy()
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
                    !IsInstalledMachineMsi(productCode.Value)) continue;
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
            if (!TrustedRegistryEntry(entry) || ExternallyManaged(key!, productCode, name)) continue;
            var target = Fingerprint([id, view.ToString(), key, name, version, publisher, kind,
                executable, sha256, .. arguments]);
            products.Add(new(target, name, version, publisher, kind, productCode, view, key!, executable, arguments, sha256));
        }
        // Two approved policies for one installed identity are ambiguous.
        return products.GroupBy(product => (product.View, product.Key.ToUpperInvariant()))
            .Where(group => group.Count() == 1).Select(group => group.Single()).ToArray();
    }

    private static bool ProtectedSoftware(string name, string publisher) =>
        YesDeskBinary.IsMatch(name) || YesDeskBinary.IsMatch(publisher) ||
        SecurityService.IsMatch(name) || SecurityService.IsMatch(publisher) ||
        System.Text.RegularExpressions.Regex.IsMatch(name, @"\b(?:driver|firmware|chipset)\b",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static bool SafeProductEntry(RegistryKey entry) =>
        entry.GetValue("SystemComponent") is not 1 &&
        entry.GetValue("ParentKeyName") is not string { Length: > 0 } &&
        entry.GetValue("ReleaseType") is not string { Length: > 0 } &&
        entry.GetValue("NoRemove") is not 1 &&
        TrustedRegistryEntry(entry);

    private static bool TrustedRegistryEntry(RegistryKey entry, bool protectsChildren = true)
    {
        // Creating a child alone cannot modify the existing product's metadata.
        var write = RegistryRights.SetValue | RegistryRights.Delete |
            RegistryRights.ChangePermissions | RegistryRights.TakeOwnership;
        if (protectsChildren) write |= RegistryRights.CreateSubKey;
        try
        {
            var acl = entry.GetAccessControl();
            return TrustedWriter(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier) &&
                !acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<RegistryAccessRule>()
                    .Any(rule => rule.AccessControlType == AccessControlType.Allow &&
                        !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
                        (rule.RegistryRights & write) != 0 && !TrustedWriter(rule.IdentityReference as SecurityIdentifier));
        }
        catch (Exception error) when (error is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return false;
        }
    }

    private sealed record RemovalBlock(string Name, string Version, string Publisher, string Reason, Guid? ProductCode);

    private static IList<RemovalProduct> ReadRemovalPolicy(string? target = null, List<RemovalBlock>? blocked = null)
    {
        var products = new Dictionary<(RegistryView, string), RemovalProduct>();
        var blockedProducts = new HashSet<Guid>();
        foreach (var legacy in ReadLegacyRemovalPolicy())
            products[(legacy.View, legacy.Key.ToUpperInvariant())] = legacy;

        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var root = machine.OpenSubKey(UninstallRoot);
            if (root is null) continue;
            var trustedRoot = TrustedRegistryEntry(root);
            foreach (var key in root.GetSubKeyNames())
            {
                if (!SafeRegistryName(key)) continue;
                try
                {
                    using var entry = root.OpenSubKey(key);
                    if (entry is null) continue;
                    Guid? product = Guid.TryParse(key, out var guid) && guid != Guid.Empty ? guid : null;
                    var installedMsi = product.HasValue && IsInstalledMachineMsi(guid);
                    var msi = installedMsi || entry.GetValue("WindowsInstaller") is 1;
                    var name = (entry.GetValue("DisplayName") as string)?.Trim();
                    var version = (entry.GetValue("DisplayVersion") as string)?.Trim();
                    var publisher = (entry.GetValue("Publisher") as string)?.Trim() ?? "";
                    var msiName = installedMsi ? MachineMsiProperty(guid, "InstalledProductName") : null;
                    var msiVersion = installedMsi ? MachineMsiProperty(guid, "VersionString") : null;
                    if (string.IsNullOrEmpty(name)) name = msiName ?? key;
                    if (string.IsNullOrEmpty(version)) version = msiVersion ?? "";
                    if (ProtectedSoftware(name, publisher) || installedMsi && ProtectedSoftware(
                            msiName ?? name,
                            MachineMsiProperty(guid, "Publisher") ?? publisher) ||
                        entry.GetValue("SystemComponent") is 1 ||
                        entry.GetValue("ParentKeyName") is string { Length: > 0 } ||
                        entry.GetValue("ReleaseType") is string { Length: > 0 } || entry.GetValue("NoRemove") is 1)
                    {
                        if (product.HasValue) blockedProducts.Add(guid);
                        blocked?.Add(new(name, version, publisher, "protected", product));
                        continue;
                    }
                    // MSI executes the machine registration by ProductCode. No command or path
                    // from the uninstall tree is used. EXE removals still require the trusted root.
                    if (!TrustedRegistryEntry(entry, protectsChildren: false) || !msi && !trustedRoot)
                    {
                        if (product.HasValue) blockedProducts.Add(guid);
                        blocked?.Add(new(name, version, publisher, "untrusted_registration", product));
                        continue;
                    }
                    if (ExternallyManaged(key, product, name))
                    {
                        if (product.HasValue) blockedProducts.Add(guid);
                        blocked?.Add(new(name, version, publisher, "windows_policy", product));
                        continue;
                    }
                    if (name.Length > 256 || version.Length is 0 or > 128 || publisher.Length > 256) continue;
                    var blockReason = msi ? "msi_identity" : "no_verified_uninstaller";
                    if (installedMsi)
                    {
                        var id = Fingerprint(["msi-machine", guid.ToString("D"), msiVersion ?? version]);
                        products[(view, key.ToUpperInvariant())] =
                            new(id, name, version, publisher, "msi", guid, view, key, null, [], null);
                    }
                    else if (!msi && BuiltInUninstaller(name, publisher) is { } recipe)
                    {
                        foreach (var folder in StandardProgramFolders(recipe.Folder))
                        {
                            var executable = Path.Combine(folder, recipe.Executable);
                            var command = entry.GetValue("UninstallString", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            var quiet = entry.GetValue("QuietUninstallString", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                            string[] silentArgs = ["/S"];
                            var registered = !string.IsNullOrEmpty(quiet) && SameQuietCommand(quiet, executable, silentArgs) ||
                                command is not null && (SameQuietCommand(command, executable, []) ||
                                    SameQuietCommand(command, executable, silentArgs));
                            if (!registered) continue;
                            if (!AllowedUninstallerPath(executable))
                            {
                                blockReason = "unverified_uninstaller_file";
                                continue;
                            }
                            using var pinned = new FileStream(executable, FileMode.Open, FileAccess.Read, FileShare.Read);
                            if (pinned.Length > 32L * 1024 * 1024) continue;
                            var hash = Convert.ToHexString(SHA256.HashData(pinned));
                            var id = Fingerprint([recipe.Id, view.ToString(), key, name, version, publisher, executable, hash]);
                            products.TryAdd((view, key.ToUpperInvariant()),
                                new(id, name, version, publisher, "exe", null, view, key, executable, silentArgs, hash));
                        }
                    }
                    if (!products.ContainsKey((view, key.ToUpperInvariant())))
                        blocked?.Add(new(name, version, publisher, blockReason, product));
                }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
                {
                    // A single unreadable registry entry or executable cannot invalidate the inventory.
                }
            }
        }
        blocked?.RemoveAll(item => item.Name.Length > 256 || item.Version.Length is 0 or > 128 ||
            item.Publisher.Length > 256);
        var result = products.Values
            .Where(value => value.Kind != "msi" || !blockedProducts.Contains(value.ProductCode!.Value))
            .GroupBy(value => value.Kind == "msi"
                ? (value.Kind, value.ProductCode.ToString(), "", "")
                : (value.Kind, value.Name, value.Version, value.Publisher))
            .Where(group => group.Select(value => value.Target).Distinct().Count() == 1)
            .Select(group => group.First()).Where(value => target is null || value.Target == target).ToArray();
        return target is null ? result.Take(128).ToArray() : result;
    }

    private static bool ExternallyManaged(string key, Guid? productCode, string name)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            if (GpsiProduct(machine, key, productCode, name)) return true;
        }
        return false;
    }

    private static bool IsSevenZip(string name, string publisher) =>
        System.Text.RegularExpressions.Regex.IsMatch(name,
            @"\A7-Zip(?: [\d.]+)?(?: \((?:x64|x86|arm64)(?: edition)?\))?\z",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant) &&
        publisher.Equals("Igor Pavlov", StringComparison.OrdinalIgnoreCase);

    internal static (string Id, string Folder, string Executable)? BuiltInUninstaller(string name, string publisher)
    {
        if (IsSevenZip(name, publisher)) return ("7zip", "7-Zip", "Uninstall.exe");
        if (publisher.Equals("Notepad++ Team", StringComparison.OrdinalIgnoreCase) &&
            System.Text.RegularExpressions.Regex.IsMatch(name,
                @"\ANotepad\+\+(?: [\d.]+)?(?: \((?:32-bit|64-bit|x86|x64|arm64)\))?\z",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant))
            return ("notepad-plus-plus", "Notepad++", "uninstall.exe");
        // The VideoLAN NSIS installer registers this exact uninstaller in Program Files.
        if (publisher.Equals("VideoLAN", StringComparison.OrdinalIgnoreCase) &&
            name.Equals("VLC media player", StringComparison.OrdinalIgnoreCase))
            return ("vlc", Path.Combine("VideoLAN", "VLC"), "uninstall.exe");
        return null;
    }

    private static IEnumerable<string> StandardProgramFolders(string program) =>
        new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
            .Select(Environment.GetFolderPath).Where(path => path.Length != 0)
            .Distinct(StringComparer.OrdinalIgnoreCase).Select(path => Path.Combine(path, program));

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

    private static object RemovalCandidates(JsonElement args)
    {
        if (args.TryGetProperty("explain", out var value) && value.ValueKind != JsonValueKind.True)
            throw new InvalidDataException();
        if (args.TryGetProperty("file_reasons", out var extra) && extra.ValueKind != JsonValueKind.True)
            throw new InvalidDataException();
        var fileReasons = args.TryGetProperty("file_reasons", out _);
        List<RemovalBlock>? blocked = args.TryGetProperty("explain", out _) ? [] : null;
        var rows = ReadRemovalPolicy(blocked: blocked).Select(product => new
        {
            product.Target, product.Name, product.Version, product.Publisher, product.Kind, product.ProductCode,
        }).ToArray();
        return blocked is null ? new { rows } : (object)new
        {
            rows,
            blocked = blocked.Distinct().Take(256).Select(item => new
            {
                item.Name, item.Version, item.Publisher, item.ProductCode,
                reason = !fileReasons && item.Reason == "unverified_uninstaller_file" ? "no_verified_uninstaller" : item.Reason,
            }).ToArray(),
        };
    }

    private static object RemoveSoftware(JsonElement args, long expires)
    {
        var target = Target(args);
        RequireInstallerIdle();
        var product = ReadRemovalPolicy(target).SingleOrDefault()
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

    private static void RequireInstallerIdle()
    {
        CleanFinishedInstaller();
        if (pendingInstaller is not null) throw new NativeFailure("installer_busy");
    }

    internal static void CleanFinishedInstaller()
    {
        if (pendingInstaller is null || !pendingInstaller.HasExited) return;
        pendingInstaller.Dispose();
        pendingInstaller = null;
        if (pendingInstallerPath is not null)
        {
            try { File.Delete(pendingInstallerPath); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            pendingInstallerPath = null;
        }
    }

    private static bool RemovalObserved(RemovalProduct product)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var entry = ProductKey(view, product.Key);
            if (entry is not null) return false;
        }
        if (product.Kind != "msi") return true;
        var status = ReadMachineMsiProperty(product.ProductCode!.Value, "State", out var state);
        return status == 1605 || status == 0 && state == "1";
    }

    internal static bool IsInstalledMachineMsi(Guid product) => MachineMsiProperty(product, "State") == "5";

    private static string? MachineMsiProperty(Guid product, string property) =>
        ReadMachineMsiProperty(product, property, out var value) == 0 ? value : null;

    private static uint ReadMachineMsiProperty(Guid product, string property, out string value)
    {
        const uint machineContext = 4;
        var buffer = new System.Text.StringBuilder(512);
        uint size = (uint)buffer.Capacity;
        var status = MsiGetProductInfoEx(product.ToString("B"), null, machineContext, property, buffer, ref size);
        value = buffer.ToString();
        return status;
    }

    [DllImport("msi.dll", EntryPoint = "MsiGetProductInfoExW", CharSet = CharSet.Unicode)]
    private static extern uint MsiGetProductInfoEx(string product, string? userSid, uint context,
        string property, System.Text.StringBuilder value, ref uint length);

    [DllImport("msi.dll", EntryPoint = "MsiQueryProductStateW", CharSet = CharSet.Unicode)]
    private static extern int MsiQueryProductState(string product);
}
