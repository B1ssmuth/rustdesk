using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;

static partial class NativeOperations
{
    private const string RemovalPolicy = @"SOFTWARE\Policies\YES Apart\YES Desk\SoftwareRemoval";
    private const string UninstallRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string AppManagement = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\AppMgmt";
    private static Process? pendingInstaller;
    private static string? pendingInstallerPath;

    private sealed record RemovalProduct(string Target, string Name, string Version, string Publisher,
        string Kind, Guid? ProductCode, RegistryView View, string Key, string? Executable,
        string[] Arguments, string? Sha256, string? Scope = null, string? PackageName = null);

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
        if (rules is null || !TrustedRegistryEntry(rules)) return products;
        foreach (var id in rules.GetSubKeyNames().Take(128))
        {
            if (!Guid.TryParseExact(id, "D", out _)) continue;
            using var rule = rules.OpenSubKey(id);
            if (rule is null || !TrustedRegistryEntry(rule) || rule.GetValue("ConfirmedNonGpsi") is not 1) continue;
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

    private sealed record RemovalBlock(string Name, string Version, string Publisher, string Reason,
        Guid? ProductCode, string? Scope = null, string? ApprovalTarget = null, string? ImageSha256 = null, string? ImagePath = null, string? ProfileHint = null);

    private static IList<RemovalProduct> ReadRemovalPolicy(string? target = null, List<RemovalBlock>? blocked = null,
        bool explainApproval = false, string? approvedTarget = null)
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
            var trustedRoot = TrustedRegistryEntry(root, protectsChildren: false);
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
                    var trustedRegistration = TrustedRegistryEntry(entry, protectsChildren: false) &&
                        (msi || trustedRoot);
                    if (!trustedRegistration && (msi || !explainApproval && approvedTarget is null))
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
                    if (name.Length > 256 || version.Length > 128 || publisher.Length > 256) continue;
                    var blockReason = msi ? "msi_identity" : "no_verified_uninstaller";
                    if (!trustedRegistration)
                    {
                        // A writable registration can identify a candidate, but cannot authorize it.
                        // Only the exact fingerprint independently approved for this device is usable.
                        var command = RegisteredQuietUninstaller(entry, out blockReason);
                        if (command is null)
                        {
                            blocked?.Add(new(name, version, publisher, blockReason, null));
                            continue;
                        }
                        using var image = new FileStream(command.Value.Executable, FileMode.Open, FileAccess.Read, FileShare.Read);
                        if (image.Length > 256L * 1024 * 1024) continue;
                        var hash = Convert.ToHexString(SHA256.HashData(image));
                        var fingerprint = Fingerprint(["approved-registered-exe-v1", view.ToString(), key,
                            name, version, publisher, command.Value.Executable, hash, .. command.Value.Arguments]);
                        if (fingerprint == approvedTarget)
                            products[(view, key.ToUpperInvariant())] = new(fingerprint, name, version, publisher,
                                "exe", null, view, key, command.Value.Executable, command.Value.Arguments, hash);
                        else if (explainApproval)
                            blocked?.Add(new(name, version, publisher, "removal_approval_required", null,
                                ApprovalTarget: fingerprint, ImageSha256: hash.ToLowerInvariant(),
                                ImagePath: command.Value.Executable,
                                ProfileHint: UninstallerProfile(command.Value.Executable, command.Value.Arguments)));
                        continue;
                    }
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
                            string[] silentArgs = recipe.Id is "git-for-windows" or "winmerge"
                                ? ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"] : ["/S"];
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
                    if (!msi && !products.ContainsKey((view, key.ToUpperInvariant())))
                    {
                        var registered = RegisteredQuietUninstaller(entry, out blockReason);
                        if (registered is { } command)
                        {
                            using var pinned = new FileStream(command.Executable, FileMode.Open, FileAccess.Read, FileShare.Read);
                            if (pinned.Length <= 256L * 1024 * 1024)
                            {
                                var hash = Convert.ToHexString(SHA256.HashData(pinned));
                                var id = Fingerprint(["registered-exe", view.ToString(), key, name, version,
                                    publisher, command.Executable, hash, .. command.Arguments]);
                                products[(view, key.ToUpperInvariant())] = new(id, name, version, publisher,
                                    "exe", null, view, key, command.Executable, command.Arguments, hash);
                            }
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
        blocked?.RemoveAll(item => item.Name.Length > 256 || item.Version.Length > 128 ||
            item.Publisher.Length > 256);
        var result = products.Values
            .Where(value => value.Kind != "msi" || !blockedProducts.Contains(value.ProductCode!.Value))
            .GroupBy(value => value.Kind == "msi"
                ? (value.Kind, value.ProductCode.ToString(), "", "")
                : (value.Kind, value.Name, value.Version, value.Publisher))
            .Where(group => group.Select(value => value.Target).Distinct().Count() == 1)
            .Select(group => group.First()).Where(value => target is null || value.Target == target).ToArray();
        return target is null ? result.Take(256).ToArray() : result;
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

    private static (string Executable, string[] Arguments)? RegisteredQuietUninstaller(
        RegistryKey entry, out string reason)
    {
        reason = "no_verified_uninstaller";
        var standard = ReadRegisteredCommand(entry, "UninstallString");
        var quiet = ReadRegisteredCommand(entry, "QuietUninstallString");
        if (quiet is null && entry.GetValue("QuietUninstallString", null,
                RegistryValueOptions.DoNotExpandEnvironmentNames) is string { Length: > 0 })
        {
            reason = "unverified_uninstaller_file";
            return null;
        }
        if (quiet is null && (standard is null || !standard.Value.Arguments.Any(IsQuietUninstallArgument)))
            return null;
        var selected = (quiet ?? standard)!.Value;
        if (!AllowedUninstallerPath(selected.Executable))
        {
            reason = "unverified_uninstaller_file";
            return null;
        }
        return selected;
    }

    internal static bool IsQuietUninstallArgument(string argument) =>
        argument.Equals("/S", StringComparison.OrdinalIgnoreCase) ||
        argument.Equals("/silent", StringComparison.OrdinalIgnoreCase) ||
        argument.Equals("/verysilent", StringComparison.OrdinalIgnoreCase) ||
        argument.Equals("/quiet", StringComparison.OrdinalIgnoreCase) ||
        argument.Equals("/qn", StringComparison.OrdinalIgnoreCase) ||
        argument.Equals("--silent", StringComparison.OrdinalIgnoreCase) ||
        argument.Equals("--quiet", StringComparison.OrdinalIgnoreCase);

    private static (string Executable, string[] Arguments)? ReadRegisteredCommand(RegistryKey key, string property)
    {
        if (key.GetValue(property, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string { Length: > 0 and <= 4096 } value ||
            value.Any(char.IsControl)) return null;
        var command = value.Trim();
        if (command.Length == 0) return null;
        if (command[0] != '"')
        {
            // An unquoted Program Files path in the registry is common. Pick
            // an explicit .exe boundary and pass lpApplicationName separately.
            var boundary = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (boundary < 0) return null;
            boundary += 4;
            if (boundary != command.Length && command[boundary] != ' ') return null;
            command = '"' + command[..boundary] + '"' + command[boundary..];
        }
        var vector = CommandLineToArgv(command, out var length);
        if (vector == IntPtr.Zero) return null;
        try
        {
            if (length is < 1 or > 32) return null;
            var executable = Marshal.PtrToStringUni(Marshal.ReadIntPtr(vector));
            if (string.IsNullOrEmpty(executable)) return null;
            var arguments = new string[length - 1];
            for (var index = 1; index < length; index++)
            {
                var argument = Marshal.PtrToStringUni(Marshal.ReadIntPtr(vector, index * IntPtr.Size));
                if (argument is null || argument.Any(char.IsControl)) return null;
                arguments[index - 1] = argument;
            }
            return (ExpandMachineUninstallerPath(executable), arguments);
        }
        finally { LocalFree(vector); }
    }

    internal static string ExpandMachineUninstallerPath(string executable)
    {
        foreach (var (variable, folder) in new[]
        {
            ("%ProgramFiles%", Environment.SpecialFolder.ProgramFiles),
            ("%ProgramW6432%", Environment.SpecialFolder.ProgramFiles),
            ("%ProgramFiles(x86)%", Environment.SpecialFolder.ProgramFilesX86),
        })
        {
            if (!executable.StartsWith(variable + @"\", StringComparison.OrdinalIgnoreCase)) continue;
            var root = Environment.GetFolderPath(folder);
            return root.Length == 0 ? executable : root + executable[variable.Length..];
        }
        return executable;
    }

    internal static string QuoteInstallerArgument(string value) =>
        "\"" + System.Text.RegularExpressions.Regex.Replace(value, @"(\\*)(""|$)", match =>
        {
            var slashes = match.Groups[1].Length;
            return new string('\\', slashes * 2 + (match.Groups[2].Length == 0 ? 0 : 1)) + match.Groups[2].Value;
        }) + "\"";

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
        if (!Path.IsPathFullyQualified(path) || path.Length is < 4 or > 512 ||
            path[1] != ':' || path.AsSpan(2).Contains(':') || Path.GetFullPath(path) != path ||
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

    private static bool TrustedWriter(SecurityIdentifier? sid) => TrustedWriterSid(sid?.Value);

    internal static bool TrustedWriterSid(string? sid) => sid is
        "S-1-5-18" or "S-1-5-32-544" or "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    [DllImport("shell32.dll", EntryPoint = "CommandLineToArgvW", CharSet = CharSet.Unicode)]
    private static extern IntPtr CommandLineToArgv(string command, out int argc);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr address);

    private static string? UninstallerProfile(string image, string[] arguments)
    {
        if (arguments is ["/S"]) return "standalone-s";
        return arguments is [var flag] && flag.Equals("/SILENT", StringComparison.OrdinalIgnoreCase) &&
            System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(image), @"\Aunins[0-9]{3}\.exe\z",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant)
            ? "inno-silent" : null;
    }

    private static object RemovalCandidates(JsonElement args, string? operatorSid = null, bool? operatorAdmin = null)
    {
        if (args.TryGetProperty("explain", out var value) && value.ValueKind != JsonValueKind.True)
            throw new InvalidDataException();
        if (args.TryGetProperty("file_reasons", out var extra) && extra.ValueKind != JsonValueKind.True)
            throw new InvalidDataException();
        var fileReasons = args.TryGetProperty("file_reasons", out _);
        List<RemovalBlock>? blocked = args.TryGetProperty("explain", out _) ? [] : null;
        var machine = ReadRemovalPolicy(blocked: blocked,
            explainApproval: args.TryGetProperty("explain_approval", out var approval) && approval.GetBoolean());
        var personal = operatorSid is null ? [] : ReadOperatorMsi(operatorSid, blocked)
            .Concat(ReadOperatorAppx(operatorSid));
        var details = args.TryGetProperty("approval_details", out _);
        var rows = personal.Concat(machine).Take(256).Select(product =>
            operatorAdmin.HasValue && product.Scope is null
            ? (object)new { product.Target, product.Name, product.Version, product.Publisher, product.Kind,
                product.ProductCode, image_path = product.Executable, image_sha256 = product.Sha256?.ToLowerInvariant(),
                profile_hint = product.Kind == "msi" ? "machine-msi-cache" :
                    product.Executable is null ? null : UninstallerProfile(product.Executable, product.Arguments),
                personal_execution = operatorAdmin.Value }
            : details && product.Kind == "exe" && product.Executable is not null && product.Sha256 is not null
            ? (object)new { product.Target, product.Name, product.Version, product.Publisher, product.Kind,
                product.ProductCode, image_path = product.Executable, image_sha256 = product.Sha256.ToLowerInvariant() }
            : product.Scope is null
            ? new { product.Target, product.Name, product.Version, product.Publisher, product.Kind, product.ProductCode }
            : product.PackageName is null
                ? new { product.Target, product.Name, product.Version, product.Publisher, product.Kind,
                    product.ProductCode, product.Scope }
                : (object)new { product.Target, product.Name, product.Version, product.Publisher, product.Kind,
                    product.ProductCode, product.Scope, product.PackageName })
            .ToArray();
        var review = args.TryGetProperty("review_target", out _) ? ReviewUninstaller(Text(args, "review_target", 64)) : null;
        if (blocked is null) return new { rows };
        var blockedRows = blocked.Distinct().Take(256).Select(item =>
            {
                var reason = !fileReasons && item.Reason == "unverified_uninstaller_file" ? "no_verified_uninstaller" : item.Reason;
                if (item.ApprovalTarget is not null)
                    return details
                        ? operatorAdmin.HasValue
                            ? (object)new { item.Name, item.Version, item.Publisher, item.ProductCode, reason,
                                item.ApprovalTarget, item.ImageSha256, item.ImagePath,
                                profile_hint = item.ProfileHint, personal_execution = operatorAdmin.Value }
                            : new { item.Name, item.Version, item.Publisher, item.ProductCode, reason,
                                item.ApprovalTarget, item.ImageSha256, item.ImagePath }
                        : new { item.Name, item.Version, item.Publisher, item.ProductCode, reason, item.ApprovalTarget };
                return item.Scope is null
                    ? (object)new { item.Name, item.Version, item.Publisher, item.ProductCode, reason }
                    : new { item.Name, item.Version, item.Publisher, item.ProductCode, reason, item.Scope };
            }).ToArray();
        return review is null ? (object)new { rows, blocked = blockedRows }
            : new { rows, blocked = blockedRows, review };
    }

    private static object? ReviewUninstaller(string target)
    {
        if (target.Length != 64 || !target.All(char.IsAsciiHexDigitLower)) throw new InvalidDataException();
        try
        {
            var product = ReadRemovalPolicy(target, approvedTarget: target).SingleOrDefault();
            if (product is null) return null;
            if (product.Kind == "msi" && product.ProductCode is Guid productCode)
            {
                var cache = MachineMsiProperty(productCode, "LocalPackage");
                var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Installer");
                var digest = cache is not null && string.Equals(Path.GetDirectoryName(cache), folder, StringComparison.OrdinalIgnoreCase)
                    && TrustedInstallerCache(new DirectoryInfo(folder)) && TrustedInstallerCache(new FileInfo(cache))
                    && CachedMsiMatchesRegistration(cache, productCode, MachineMsiProperty(productCode, "VersionString"))
                    ? ReviewDependency(cache, 512L * 1024 * 1024) : null;
                return new { target, dependency_sha256 = digest, signature_status = "not_applicable" };
            }
            if (product.Executable is not { } image || !AllowedUninstallerPath(image)) return null;
            var inno = UninstallerProfile(image, product.Arguments) == "inno-silent";
            return new
            {
                target, dependency_sha256 = inno ? ReviewDependency(Path.ChangeExtension(image, ".dat"), 4L * 1024 * 1024, innoLog: true) : null,
                signature_status = TrustedUninstallerSignature(image) ? "trusted" : "not_verified",
            };
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return new { target, signature_status = "unavailable" };
        }
    }

    private static string? ReviewDependency(string path, long limit, bool innoLog = false)
    {
        if (!TrustedInstallerCache(new FileInfo(path))) return null;
        using var handle = OpenInstallerForOperator(path, 0x81, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (handle.IsInvalid) return null;
        using var stream = FileContent(handle, FileAccess.Read);
        if (stream.Length > limit || innoLog && !SafeInnoLog(stream)) return null;
        stream.Position = 0;
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    internal static Task<object> ListRemovalForOperator(NativeJobs.Job job) =>
        RunAsOperator(job, "operator_identity", identity => Task.FromResult(
            RemovalCandidates(Arguments(job.Arguments, "explain", "file_reasons", "operator_inventory", "operator_context",
                "explain_approval", "approval_details", "operator_removal_rights", "review_target"), job.OperatorSid,
                job.Arguments.TryGetProperty("operator_removal_rights", out _)
                    ? new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) : null)));

    private static IEnumerable<RemovalProduct> ReadOperatorMsi(string sid, List<RemovalBlock>? blocked = null)
    {
        var seen = new HashSet<Guid>();
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, view);
            using var root = users.OpenSubKey(sid + "\\" + UninstallRoot);
            if (root is null) continue;
            foreach (var key in root.GetSubKeyNames())
            {
                if (!SafeRegistryName(key)) continue;
                using var entry = root.OpenSubKey(key);
                if (entry?.GetValue("DisplayName") is not string { Length: > 0 and <= 256 } label) continue;
                var version = entry.GetValue("DisplayVersion") as string ?? "";
                var publisher = entry.GetValue("Publisher") as string ?? "";
                if (version.Length > 128 || publisher.Length > 256) continue;
                Guid? product = Guid.TryParse(key, out var guid) && guid != Guid.Empty ? guid : null;
                if (product is not null && !seen.Add(guid)) continue;
                var contexts = product is null ? [] : new uint[] { 1, 2 }.Where(context =>
                    ReadMsiProperty(guid, sid, context, "State", out var state) == 0 && state == "5").ToArray();
                var reason = entry.GetValue("SystemComponent") is 1 || entry.GetValue("NoRemove") is 1 ||
                    entry.GetValue("ParentKeyName") is string { Length: > 0 } ||
                    entry.GetValue("ReleaseType") is string { Length: > 0 } || ProtectedSoftware(label, publisher)
                    ? "protected" : product is null && entry.GetValue("WindowsInstaller") is not 1
                        ? "no_verified_uninstaller" : contexts.Length != 1 || IsInstalledMachineMsi(guid)
                            ? "msi_identity" : null;
                if (reason is null)
                {
                    if (ReadMsiProperty(guid, sid, contexts[0], "InstalledProductName", out var canonical) != 0 ||
                        ReadMsiProperty(guid, sid, contexts[0], "Publisher", out var signedPublisher) != 0 ||
                        ReadMsiProperty(guid, sid, contexts[0], "VersionString", out var signedVersion) != 0 ||
                        canonical is not { Length: > 0 and <= 256 } || signedPublisher.Length > 256 ||
                        signedVersion is not { Length: > 0 and <= 128 })
                        reason = "msi_identity";
                    else if (ProtectedSoftware(canonical, signedPublisher)) reason = "protected";
                    else if (ExternallyManaged(key, product, canonical)) reason = "windows_policy";
                    else
                    {
                        var id = Fingerprint(["msi-user", sid, guid.ToString("D"), contexts[0].ToString(), signedVersion]);
                        yield return new(id, canonical, signedVersion, signedPublisher, "msi", guid, view, key,
                            null, [], null, "operator");
                    }
                }
                if (reason is not null)
                    blocked?.Add(new(label, version.Length == 0 ? "—" : version, publisher, reason, product, "operator"));
            }
        }
    }

    internal static bool ValidAppxFullName(string? name) =>
        name is { Length: > 0 and <= 256 } && System.Text.RegularExpressions.Regex.IsMatch(name,
            @"\A[A-Za-z0-9][A-Za-z0-9.\-]*_[0-9]+(?:\.[0-9]+){3}_(?:x86|x64|arm|arm64|neutral)_[A-Za-z0-9.\-]*_[a-z0-9]{13}\z",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static IEnumerable<RemovalProduct> ReadOperatorAppx(string sid)
    {
        // Only inventory is read with the service identity. The removal below
        // runs in the operator's token and resolves the exact package again.
        var packages = WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle,
            Monitoring.RemovableStorePackages);
        foreach (var package in packages)
        {
            if (package.UserSid != sid || !ValidAppxFullName(package.PackageName) ||
                ProtectedSoftware(package.Name, package.Publisher ?? "") ||
                ExternallyManaged(package.PackageName!, null, package.Name)) continue;
            var target = Fingerprint(["appx-user", sid, package.PackageName!]);
            yield return new(target, package.Name, package.Version ?? "", package.Publisher ?? "",
                "appx", null, RegistryView.Default, package.PackageName!, null, [], null, "operator", package.PackageName);
        }
    }

    private static object RemoveOperatorAppx(WindowsIdentity owner, RemovalProduct product, long expires)
    {
        var name = product.PackageName;
        if (!ValidAppxFullName(name)) throw new NativeFailure("software_policy");
        // The entire command is fixed except for a strictly validated package identity.
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            Import-Module (Join-Path $PSHOME 'Modules/Appx/Appx.psd1')
            $fullName = '{{name}}'
            $name = $fullName.Split('_')[0]
            $installed = @(Appx\Get-AppxPackage -Name $name |
              Where-Object PackageFullName -eq $fullName)
            if ($installed.Count -ne 1 -or $installed[0].NonRemovable -ne $false -or
                [string]$installed[0].SignatureKind -ne 'Store' -or
                $installed[0].IsFramework -or $installed[0].IsResourcePackage) { exit 1603 }
            Appx\Remove-AppxPackage -Package $fullName
            if (Appx\Get-AppxPackage -Name $name | Where-Object PackageFullName -eq $fullName) { exit 1603 }
            exit 0
            """;
        var executable = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        using var execution = OpenInstallerForOperator(executable, 0x21, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (execution.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        EnsureJobCurrent(expires);
        var code = StartOperatorUninstaller(owner, executable,
            ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
             Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script))], execution);
        return new { removed = code == 0, exit_code = code, timed_out = code is null, reboot_required = false };
    }

    internal static object ExecuteMaintenanceRemoval(JsonElement arguments, long expires)
    {
        using var executor = WindowsIdentity.GetCurrent();
        if (!executor.IsSystem) throw new NativeFailure("maintenance_authorization");
        var args = Arguments(arguments, "target", "kind", "profile", "sha256", "dependency_sha256");
        var target = Target(args);
        var kind = Text(args, "kind", 3);
        RequireInstallerIdle();
        if (kind == "exe") return ExecuteMaintenanceExe(executor, args, target, expires);
        if (kind != "msi" || args.TryGetProperty("dependency_sha256", out _))
            throw new InvalidDataException();
        var external = args.TryGetProperty("profile", out var msiProfile);
        if (external ? msiProfile.GetString() != "machine-msi-cache" : args.TryGetProperty("sha256", out _))
            throw new InvalidDataException();
        var product = ReadRemovalPolicy(target).SingleOrDefault(item =>
            item.Target == target && item.Kind == "msi" && item.ProductCode.HasValue)
            ?? throw new NativeFailure("software_policy");
        var code = product.ProductCode!.Value;
        var cached = MachineMsiProperty(code, "LocalPackage");
        var cacheRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Installer");
        if (cached is null || !Path.IsPathFullyQualified(cached) || cached.Length < 4 ||
            cached[1] != ':' || cached.AsSpan(2).Contains(':') || Path.GetFullPath(cached) != cached ||
            !string.Equals(Path.GetDirectoryName(cached), cacheRoot, StringComparison.OrdinalIgnoreCase) ||
            !Path.GetExtension(cached).Equals(".msi", StringComparison.OrdinalIgnoreCase) ||
            !TrustedInstallerCache(new FileInfo(cached)) || !TrustedInstallerCache(new DirectoryInfo(cacheRoot)))
            throw new NativeFailure("installer_integrity");

        if (external)
        {
            using var cache = OpenInstallerForOperator(cached, 0x81, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            using var data = cache.IsInvalid ? null : FileContent(cache, FileAccess.Read);
            if (data is null || !MatchesUninstallDigest(data, Text(args, "sha256", 64), 512L * 1024 * 1024) ||
                !CachedMsiMatchesRegistration(cached, code, MachineMsiProperty(code, "VersionString")))
                throw new NativeFailure("installer_integrity");
        }

        var executable = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
        using var execution = OpenInstallerForOperator(executable, 0x21, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (execution.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        EnsureJobCurrent(expires);
        var exitCode = StartOperatorUninstaller(executor, executable,
            ["/x", code.ToString("B"), "/qn", "/norestart", "REBOOT=ReallySuppress"], execution);
        return new
        {
            removed = exitCode is 0 or 3010 or 1641 && Confirm(() => RemovalObserved(product)),
            exit_code = exitCode, timed_out = exitCode is null,
            reboot_required = exitCode is 3010 or 1641,
            executor_sid = executor.User!.Value, executor_context = "maintenance",
        };
    }

    private static bool CachedMsiMatchesRegistration(string cache, Guid code, string? registeredVersion)
    {
        if (MsiOpenDatabase(cache, IntPtr.Zero, out var database) != 0) return false;
        try
        {
            var cachedCode = ReadCachedMsiProperty(database, "SELECT `Value` FROM `Property` WHERE `Property` = 'ProductCode'");
            if (!Guid.TryParse(cachedCode, out var actual) || actual != code) return false;
            var cachedVersion = ReadCachedMsiProperty(database, "SELECT `Value` FROM `Property` WHERE `Property` = 'ProductVersion'");
            return Version.TryParse(registeredVersion, out var registered) && Version.TryParse(cachedVersion, out var package) &&
                registered.Major == package.Major && registered.Minor == package.Minor &&
                Math.Max(0, registered.Build) == Math.Max(0, package.Build);
        }
        finally { MsiCloseHandle(database); }
    }

    private static string? ReadCachedMsiProperty(uint database, string sql)
    {
        if (MsiDatabaseOpenView(database, sql, out var view) != 0) return null;
        try
        {
            if (MsiViewExecute(view, 0) != 0 || MsiViewFetch(view, out var record) != 0) return null;
            try
            {
                var value = new System.Text.StringBuilder(128);
                var length = (uint)value.Capacity;
                return MsiRecordGetString(record, 1, value, ref length) == 0 ? value.ToString() : null;
            }
            finally { MsiCloseHandle(record); }
        }
        finally { MsiCloseHandle(view); }
    }

    [DllImport("msi.dll", EntryPoint = "MsiOpenDatabaseW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiOpenDatabase(string name, IntPtr persist, out uint database);
    [DllImport("msi.dll", EntryPoint = "MsiDatabaseOpenViewW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiDatabaseOpenView(uint database, string query, out uint view);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiViewExecute(uint view, uint arguments);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiViewFetch(uint view, out uint record);
    [DllImport("msi.dll", EntryPoint = "MsiRecordGetStringW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint MsiRecordGetString(uint record, uint field, System.Text.StringBuilder value, ref uint length);
    [DllImport("msi.dll", ExactSpelling = true)]
    private static extern uint MsiCloseHandle(uint handle);

    private static object ExecuteMaintenanceExe(WindowsIdentity executor, JsonElement args, string target, long expires)
    {
        var profile = Text(args, "profile", 32);
        var inno = profile == "inno-silent";
        if (!inno && profile is not ("standalone-s" or "verified-standalone-s"))
            throw new InvalidDataException();
        if (inno != args.TryGetProperty("dependency_sha256", out _)) throw new InvalidDataException();
        var digest = Text(args, "sha256", 64);
        var product = ReadRemovalPolicy(target, approvedTarget: target).SingleOrDefault(item =>
            item.Target == target && item.Kind == "exe" && item.ProductCode is null)
            ?? throw new NativeFailure("software_policy");
        if (product.Arguments is not [var registered] ||
            (inno ? !registered.Equals("/SILENT", StringComparison.OrdinalIgnoreCase) : registered != "/S") ||
            product.Executable is not { } executable ||
            !string.Equals(product.Sha256, digest, StringComparison.OrdinalIgnoreCase) ||
            !AllowedUninstallerPath(executable))
            throw new NativeFailure("installer_integrity");

        using var execution = OpenInstallerForOperator(executable, 0x21, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (execution.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        using (var stream = FileContent(execution, FileAccess.Read))
        {
            if (!MatchesUninstallDigest(stream, digest, 256L * 1024 * 1024))
                throw new NativeFailure("installer_integrity");
        }

        if (profile != "standalone-s" && !TrustedUninstallerSignature(executable))
            throw new NativeFailure("uninstaller_signature");
        if (inno)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(executable), @"\Aunins[0-9]{3}\.exe\z",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant))
                throw new NativeFailure("uninstaller_dependencies");
            var logPath = Path.ChangeExtension(executable, ".dat");
            if (!TrustedInstallerCache(new FileInfo(logPath))) throw new NativeFailure("uninstaller_dependencies");
            using var logHandle = OpenInstallerForOperator(logPath, 0x81, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            using var log = logHandle.IsInvalid ? null : FileContent(logHandle, FileAccess.Read);
            if (log is null || !MatchesUninstallDigest(log, Text(args, "dependency_sha256", 64), 4L * 1024 * 1024))
                throw new NativeFailure("uninstaller_dependencies");
            log.Position = 0;
            if (!SafeInnoLog(log)) throw new NativeFailure("uninstaller_dependencies");
        }
        EnsureJobCurrent(expires);
        var command = inno ? new[] { "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART" } : ["/S"];
        var code = StartOperatorUninstaller(executor, executable, command, execution);
        return new
        {
            removed = code is 0 or 3010 or 1641 && Confirm(() => RemovalObserved(product)),
            exit_code = code, timed_out = code is null,
            reboot_required = code is 3010 or 1641,
            executor_sid = executor.User!.Value, executor_context = "maintenance",
        };
    }

    private static bool MatchesUninstallDigest(Stream stream, string digest, long limit) =>
        digest.Length == 64 && digest.All(char.IsAsciiHexDigit) && stream.Length <= limit &&
        CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream), Convert.FromHexString(digest));

    // Format defined by TUninstallLogHeader and TUninstallLog.Load in Inno Setup.
    // Code-bearing records and operations which load installed DLLs are excluded.
    internal static bool SafeInnoLog(Stream log)
    {
        if (log.Length is < 460 or > 4 * 1024 * 1024) return false;
        using var reader = new BinaryReader(log, System.Text.Encoding.ASCII, leaveOpen: true);
        var header = reader.ReadBytes(448);
        if (header.Length != 448) return false;
        var id = System.Text.Encoding.ASCII.GetString(header, 0, 64).TrimEnd('\0');
        if (id is not ("Inno Setup Uninstall Log (b)" or "Inno Setup Uninstall Log (b) 64-bit"))
            return false;
        var version = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(320));
        var count = BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(324));
        var length = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(328));
        if (version is < 1 or > 1055 || count is < 1 or > 50000 || length != log.Length ||
            InnoCrc(header.AsSpan(0, 444)) != BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(444)))
            return false;
        using var records = new MemoryStream();
        while (log.Position < length)
        {
            if (length - log.Position < 12) return false;
            var size = reader.ReadUInt32();
            var inverse = reader.ReadUInt32();
            var crc = reader.ReadUInt32();
            if (size is < 1 or > 4096 || inverse != ~size || size > length - log.Position)
                return false;
            var bytes = reader.ReadBytes((int)size);
            if (bytes.Length != size || InnoCrc(bytes) != crc) return false;
            records.Write(bytes);
        }
        records.Position = 0;
        using var entries = new BinaryReader(records);
        for (var index = 0; index < count; index++)
        {
            if (records.Length - records.Position < 10) return false;
            var type = entries.ReadUInt16();
            var flags = entries.ReadUInt32();
            var size = entries.ReadUInt32();
            if (type is not (0x10 or 0x11 or >= 0x81 and <= 0x89 or 0x8B or 0x8C) ||
                type == 0x82 && (flags & (16u | 64u | 4096u | 16384u)) != 0 ||
                size > records.Length - records.Position ||
                !ValidInnoFields(entries.ReadBytes((int)size)))
                return false;
        }
        return records.Position == records.Length;
    }

    private static bool ValidInnoFields(ReadOnlySpan<byte> fields)
    {
        while (!fields.IsEmpty)
        {
            var marker = fields[0];
            fields = fields[1..];
            if (marker == 0xff) return fields.IsEmpty;
            var bytes = (int)marker;
            if (marker == 0xfd)
            {
                if (fields.Length < 2) return false;
                bytes = BinaryPrimitives.ReadUInt16LittleEndian(fields);
                fields = fields[2..];
            }
            else if (marker == 0xfe)
            {
                if (fields.Length < 4) return false;
                bytes = BinaryPrimitives.ReadInt32LittleEndian(fields);
                fields = fields[4..];
                if (bytes < 0)
                {
                    if (bytes == int.MinValue || (bytes & 1) != 0) return false;
                    bytes = -bytes;
                }
            }
            if (bytes > fields.Length) return false;
            fields = fields[bytes..];
        }
        return false;
    }

    private static uint InnoCrc(ReadOnlySpan<byte> bytes)
    {
        var crc = uint.MaxValue;
        foreach (var value in bytes)
        {
            crc ^= value;
            for (var bit = 0; bit < 8; bit++)
                crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xedb88320u : 0u);
        }
        return ~crc;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UninstallerTrustFile
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public IntPtr File, Subject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UninstallerTrustData
    {
        public uint Size;
        public IntPtr Callback, Client;
        public uint Ui, Revocation, Choice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr State, Url;
        public uint Flags, UiContext;
        public IntPtr SignatureSettings;
    }

    private static bool TrustedUninstallerSignature(string path)
    {
        var file = new UninstallerTrustFile { Size = (uint)Marshal.SizeOf<UninstallerTrustFile>(), Path = path };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<UninstallerTrustFile>());
        try
        {
            Marshal.StructureToPtr(file, pointer, false);
            var data = new UninstallerTrustData
            {
                Size = (uint)Marshal.SizeOf<UninstallerTrustData>(), File = pointer,
                Ui = 2, Revocation = 1, Choice = 1, Flags = 0x1000 | 0x80,
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            return WinVerifyTrust(new IntPtr(-1), ref action, ref data) == 0;
        }
        finally
        {
            Marshal.DestroyStructure<UninstallerTrustFile>(pointer);
            Marshal.FreeHGlobal(pointer);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref UninstallerTrustData data);

    private static bool TrustedInstallerCache(FileSystemInfo path)
    {
        if (!path.Exists || (path.Attributes & FileAttributes.ReparsePoint) != 0) return false;
        FileSystemSecurity acl = path is FileInfo file
            ? file.GetAccessControl() : ((DirectoryInfo)path).GetAccessControl();
        const FileSystemRights mutations = FileSystemRights.Write |
            FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        return TrustedWriter(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier) &&
            !acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>()
                .Any(rule => rule.AccessControlType == AccessControlType.Allow &&
                    !rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly) &&
                    (rule.FileSystemRights & mutations) != 0 &&
                    !TrustedWriter(rule.IdentityReference as SecurityIdentifier));
    }

    internal static Task<object> ExecuteOperatorRemoval(NativeJobs.Job job) =>
        RunAsOperator(job, "operator_identity", owner =>
        {
            var args = Arguments(job.Arguments, "target", "operator_context", "operator_product", "appx_product", "approved_exe");
            var target = Target(args);
            RequireInstallerIdle();
            var personal = args.TryGetProperty("operator_product", out var scope) && scope.GetBoolean();
            var appx = args.TryGetProperty("appx_product", out var format) && format.GetBoolean();
            var approved = args.TryGetProperty("approved_exe", out var permission) && permission.GetBoolean();
            if (appx && !personal || approved && personal) throw new InvalidDataException();
            var product = (appx ? ReadOperatorAppx(job.OperatorSid)
                : personal ? ReadOperatorMsi(job.OperatorSid) : ReadRemovalPolicy(target, approvedTarget: approved ? target : null))
                .SingleOrDefault(item => item.Target == target)
                ?? throw new NativeFailure("software_policy");
            if (appx) return Task.FromResult(RemoveOperatorAppx(owner, product, job.Expires));
            var executable = product.Executable ?? Path.Combine(Environment.SystemDirectory, "msiexec.exe");
            using var execution = OpenInstallerForOperator(executable, 0x21, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            if (execution.IsInvalid) throw new NativeFailure("windows_permission");
            if (product.Sha256 is { } expected)
            {
                using var pinned = FileContent(execution, FileAccess.Read);
                if (pinned.Length > 256L * 1024 * 1024 ||
                    !CryptographicOperations.FixedTimeEquals(SHA256.HashData(pinned), Convert.FromHexString(expected)))
                    throw new NativeFailure("software_policy");
            }
            EnsureJobCurrent(job.Expires);
            var arguments = product.Kind == "msi"
                ? new[] { "/x", product.ProductCode!.Value.ToString("B"), "/qn", "/norestart", "REBOOT=ReallySuppress" }
                : product.Arguments;
            var code = StartOperatorUninstaller(owner, executable, arguments, execution);
            var removed = code is 0 or 3010 or 1641 && Confirm(() => personal
                ? new uint[] { 1, 2 }.All(context =>
                {
                    var status = ReadMsiProperty(product.ProductCode!.Value, job.OperatorSid, context, "State", out var state);
                    return status == 1605 || status == 0 && state == "1";
                })
                : RemovalObserved(product));
            return Task.FromResult<object>(new
            {
                removed, exit_code = code, timed_out = code is null,
                reboot_required = code is 3010 or 1641,
            });
        });

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle OpenInstallerForOperator(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    private static int? StartOperatorUninstaller(WindowsIdentity owner, string executable, string[] arguments,
        SafeFileHandle execution)
    {
        if (!DuplicateTokenEx(owner.AccessToken, 0x000B, IntPtr.Zero, 2, 1, out var primary))
            throw new NativeFailure("operator_identity");
        using (primary)
        {
            var launched = WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle, () =>
            {
                if (!CreateEnvironmentBlock(out var environment, primary, false))
                    throw new NativeFailure("operator_identity");
                try
                {
                    var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>() };
                    var command = new System.Text.StringBuilder(string.Join(' ',
                        new[] { executable }.Concat(arguments).Select(QuoteInstallerArgument)));
                    if (!CreateProcessAsUser(primary, executable, command, IntPtr.Zero, IntPtr.Zero, false,
                        0x08000400, environment, Environment.SystemDirectory, ref startup, out var result))
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    return result;
                }
                finally { DestroyEnvironmentBlock(environment); }
            });
            execution.Dispose(); // The executable may be removed by its own registered uninstall routine.
            using var handle = new SafeProcessHandle(launched.Process, ownsHandle: true);
            CloseHandle(launched.Thread);
            var result = WaitForSingleObject(handle, 120_000);
            if (result == 258)
            {
                try { pendingInstaller = Process.GetProcessById((int)launched.Pid); }
                catch (ArgumentException) { }
                return null;
            }
            if (result != 0 || !ReadMsiProcessExit(handle, out var exitCode))
                throw new NativeFailure("operation_failed");
            return unchecked((int)exitCode);
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "GetExitCodeProcess", ExactSpelling = true)]
    private static extern bool ReadMsiProcessExit(SafeProcessHandle process, out uint exitCode);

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

    private static uint ReadMachineMsiProperty(Guid product, string property, out string value) =>
        ReadMsiProperty(product, null, 4, property, out value);

    private static uint ReadMsiProperty(Guid product, string? sid, uint context, string property, out string value)
    {
        var buffer = new System.Text.StringBuilder(512);
        uint size = (uint)buffer.Capacity;
        var status = MsiGetProductInfoEx(product.ToString("B"), sid, context, property, buffer, ref size);
        value = buffer.ToString();
        return status;
    }

    [DllImport("msi.dll", EntryPoint = "MsiGetProductInfoExW", CharSet = CharSet.Unicode)]
    private static extern uint MsiGetProductInfoEx(string product, string? userSid, uint context,
        string property, System.Text.StringBuilder value, ref uint length);

    [DllImport("msi.dll", EntryPoint = "MsiQueryProductStateW", CharSet = CharSet.Unicode)]
    private static extern int MsiQueryProductState(string product);
}
