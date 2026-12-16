using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

static partial class NativeOperations
{
    private const uint ReadData = 1, WriteData = 2, AddDirectory = 4, ReadAttributes = 0x80, DeleteAccess = 0x10000;
    private const uint ShareRead = 1;
    private const FileAttributes DirectoryAttributes = FileAttributes.Directory | FileAttributes.ReparsePoint;
    private const FileAttributes BlockedAttributes = FileAttributes.ReparsePoint | FileAttributes.Device;
    private static readonly HashSet<string> ProtectedFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows", "WinNT", "Windows.old", "WindowsApps", "YESDesk", "YES Desk", "YESDeskAgent", "YES Desk Agent", "RustDesk",
        "YesDesk.exe", "YesDeskAgent.exe", "RustDesk.exe",
        "System Volume Information", "Recovery", "Boot", "EFI", "$Recycle.Bin", "Config.Msi",
        "Documents and Settings", "AppData", "Application Data", "Local Settings",
        ".ssh", ".aws", ".azure", ".gnupg", ".kube", ".git", ".config", ".docker", ".terraform",
        ".npmrc", ".netrc", ".pypirc", ".git-credentials", ".env", "NTUSER.DAT", "UsrClass.dat",
        "pagefile.sys", "swapfile.sys", "hiberfil.sys", "bootmgr", "bootnxt", "BCD", "SAM", "SECURITY",
        "RustDesk.toml", "RustDesk2.toml", "id_ed25519", "id_rsa", "id_ecdsa",
    };
    private static readonly Regex FileDeviceName = new(
        @"\A(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    internal static bool ValidManagedFileComponent(string? value) =>
        value is { Length: > 0 and <= 240 } && value != "." && value != ".." &&
        value == value.Trim() && !value.EndsWith('.') && !value.Contains('~') &&
        !value.StartsWith(".yesdesk-", StringComparison.OrdinalIgnoreCase) &&
        !value.Any(ch => ch < 32 || ch is >= (char)127 and <= (char)159 ||
            "<>:\"/\\|?*".Contains(ch)) &&
        !FileDeviceName.IsMatch(value.Split('.', 2)[0].TrimEnd(' '));

    private static readonly HashSet<string> ProtectedVolumeContainers = new(
        new[] { "Users", "Program Files", "Program Files (x86)", "ProgramData" }
            .Concat(new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86,
                Environment.SpecialFolder.CommonApplicationData }
                .Select(folder => Path.GetFileName(Environment.GetFolderPath(folder)))
                .Where(name => !string.IsNullOrEmpty(name))),
        StringComparer.OrdinalIgnoreCase);

    internal static bool ProtectedManagedFileComponent(string name) =>
        ProtectedFileNames.Contains(name) ||
        name.StartsWith(".env.", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("NTUSER.DAT.", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("UsrClass.dat.", StringComparison.OrdinalIgnoreCase) ||
        Path.GetExtension(name).ToLowerInvariant() is ".key" or ".pem" or ".pfx" or ".p12" or ".kdbx";

    private static void RequireFileName(string? name)
    {
        if (!ValidManagedFileComponent(name)) throw new InvalidDataException();
        if (ProtectedManagedFileComponent(name!)) throw new NativeFailure("file_scope");
    }

    internal static Task<object> ExecuteOperatorFile(Uri root, string agentToken,
        NativeJobs.Job job, CancellationToken stop) =>
        RunAsOperator(job, "file_identity", async _ => job.Operation switch
        {
            "file_list" => ListManagedFiles(Arguments(job.Arguments, "drive", "components", "operator_context", "offset"), job.Expires),
            "file_change" => await ChangeManagedFile(root, agentToken, job, stop),
            "file_transfer" => await TransferManagedFile(root, agentToken, job, stop),
            _ => throw new InvalidDataException(),
        });

    private static async Task<object> RunAsOperator(NativeJobs.Job job, string identityError,
        Func<WindowsIdentity, Task<object>> operation)
    {
        // S4U obtains a local impersonation token from Windows. The name is
        // resolved from the signed SID and the returned token is checked again.
        if (!job.Arguments.TryGetProperty("operator_context", out var context) || context.ValueKind != JsonValueKind.True)
            throw new NativeFailure(identityError);
        EnsureJobCurrent(job.Expires);
        WindowsIdentity identity;
        try
        {
            var sid = new SecurityIdentifier(job.OperatorSid);
            var account = (NTAccount)sid.Translate(typeof(NTAccount));
            var principal = new StringBuilder(1024);
            var length = (uint)principal.Capacity;
            if (!TranslateFileAccount(account.Value, 2, 8, principal, ref length))
                throw new NativeFailure(identityError);
            identity = new WindowsIdentity(principal.ToString());
        }
        catch (Exception error) when (error is SecurityException or IdentityNotMappedException or
                                      UnauthorizedAccessException or System.ComponentModel.Win32Exception or ArgumentException)
        {
            throw new NativeFailure(identityError);
        }
        using (identity)
        {
            if (identity.User?.Value != job.OperatorSid || identity.IsSystem || identity.AccessToken.IsInvalid)
                throw new NativeFailure(identityError);
            return await WindowsIdentity.RunImpersonatedAsync(identity.AccessToken, async () =>
            {
                using var effective = WindowsIdentity.GetCurrent(ifImpersonating: true);
                if (effective?.User?.Value != job.OperatorSid ||
                    effective.ImpersonationLevel is not (TokenImpersonationLevel.Impersonation or TokenImpersonationLevel.Delegation))
                    throw new NativeFailure(identityError);
                EnsureJobCurrent(job.Expires);
                return await operation(identity);
            });
        }
    }

    [DllImport("secur32.dll", EntryPoint = "TranslateNameW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool TranslateFileAccount(string account, int inputFormat, int outputFormat,
        StringBuilder translated, ref uint length);

    private sealed record FileEntry(string Name, FileAttributes Attributes, long Size, long Modified)
    {
        public bool Directory => (Attributes & FileAttributes.Directory) != 0;
        public bool Readable => ValidManagedFileComponent(Name) && !ProtectedManagedFileComponent(Name) &&
            (Attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) == 0;
    }

    private static object ListManagedFiles(JsonElement args, long expires)
    {
        if (!args.TryGetProperty("drive", out var driveNode))
        {
            if (args.TryGetProperty("components", out _)) throw new InvalidDataException();
            var drives = new List<string>();
            foreach (var drive in DriveInfo.GetDrives())
            {
                EnsureJobCurrent(expires);
                try
                {
                    using var volume = OpenVolume(drive, ReadData | ReadAttributes);
                    drives.Add(drive.Name[..1]);
                }
                catch (NativeFailure) { }
                catch (Exception error) when (MissingProcessData(error)) { }
            }
            return new { drives };
        }

        var components = args.GetProperty("components");
        var offset = Number(args, "offset", 0, 9_007_199_254_740_991) ?? 0;
        using var directory = PinManagedDirectory(driveNode.GetString(), components, ReadData, expires, browsing: true);
        var restricted = components.EnumerateArray().Any(part => ProtectedManagedFileComponent(part.GetString()!));
        var entries = new List<object>();
        var position = 0L;
        var truncated = false;
        foreach (var entry in EnumerateManagedDirectory(directory.Handle))
        {
            EnsureJobCurrent(expires);
            // Internal staging files are not completed user files.
            if (entry.Name.StartsWith(".yesdesk-", StringComparison.OrdinalIgnoreCase)) continue;
            if (position++ < offset) continue;
            if (entries.Count == 512)
            {
                truncated = true;
                break;
            }
            entries.Add(new
            {
                name = entry.Name,
                directory = entry.Directory,
                size = entry.Directory ? (long?)null : entry.Size,
                modified = Stamp(DateTime.FromFileTimeUtc(entry.Modified)),
                browse = entry.Directory && ValidManagedFileComponent(entry.Name) &&
                    (entry.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Device)) == 0,
                operable = !restricted && entry.Readable &&
                    (components.GetArrayLength() != 0 || !ProtectedVolumeContainers.Contains(entry.Name)),
                readable = !restricted && !entry.Directory && entry.Readable,
                hidden = (entry.Attributes & (FileAttributes.Hidden | FileAttributes.System)) != 0,
            });
        }
        return new { entries, truncated, next_offset = truncated ? offset + entries.Count : (long?)null,
            writable_scope = !restricted };
    }

    private sealed class ManagedDirectory(List<SafeFileHandle> pins) : IDisposable
    {
        public SafeFileHandle Handle => pins[^1];
        public bool Contains(ManagedFileInfo file) => pins.Any(pin =>
        {
            var info = InspectManagedFile(pin);
            return info.Volume == file.Volume && info.IndexHigh == file.IndexHigh && info.IndexLow == file.IndexLow;
        });
        public void Dispose()
        {
            for (var index = pins.Count - 1; index >= 0; index--) pins[index].Dispose();
        }
    }

    private static ManagedDirectory PinManagedDirectory(string? drive, JsonElement components, uint access, long expires, bool browsing = false)
    {
        if (drive is not { Length: 1 } || drive[0] is < 'A' or > 'Z' ||
            components.ValueKind != JsonValueKind.Array || components.GetArrayLength() > 32)
            throw new InvalidDataException();
        var segments = components.EnumerateArray().Select(part => part.GetString()).ToArray();
        foreach (var name in segments)
        {
            if (browsing && !ValidManagedFileComponent(name)) throw new InvalidDataException();
            if (!browsing) RequireFileName(name);
        }
        if (segments.Sum(name => name!.Length + 1) > 4000) throw new InvalidDataException();
        var pins = new List<SafeFileHandle>();
        try
        {
            pins.Add(OpenVolume(new DriveInfo(drive + @":\"), ReadAttributes |
                (segments.Length == 0 ? access : 0)));
            for (var i = 0; i < segments.Length; i++)
            {
                EnsureJobCurrent(expires);
                pins.Add(OpenFileRelative(pins[^1], segments[i]!, ReadAttributes |
                    (i == segments.Length - 1 ? access : 0), directory: true, share: 3));
            }
            return new(pins);
        }
        catch
        {
            foreach (var pin in pins) pin.Dispose();
            throw;
        }
    }

    internal static bool ValidManagedFileAction(string action, string? name, string? destination) =>
        ValidManagedFileComponent(name) && action switch
        {
            "mkdir" or "delete" => destination is null,
            "rename" or "copy" or "move" => ValidManagedFileComponent(destination),
            _ => false,
        };

    internal static uint ManagedSourceAccess(string action, bool directory, bool recursive, bool crossVolume) =>
        ReadAttributes |
        (action == "copy" || action == "move" && crossVolume ||
         directory && (recursive || action is "rename" or "move") ? ReadData : 0) |
        (action == "copy" ? 0 : DeleteAccess);

    private static async Task<object> ChangeManagedFile(Uri root, string token, NativeJobs.Job job, CancellationToken stop)
    {
        var args = Arguments(job.Arguments, "action", "drive", "components", "name",
            "destination", "destination_components", "destination_drive", "limit", "operator_context", "recursive");
        var action = Text(args, "action", 8);
        var name = Text(args, "name", 240);
        var destination = args.TryGetProperty("destination", out var target) ? target.GetString() : null;
        var recursive = args.TryGetProperty("recursive", out var recurse) && recurse.GetBoolean();
        if (recursive && action is not ("copy" or "move" or "delete"))
            throw new InvalidDataException();
        var hasDestination = args.TryGetProperty("destination_components", out var targetFolder);
        if (!ValidManagedFileAction(action, name, destination) ||
            hasDestination != (action is "copy" or "move") ||
            args.TryGetProperty("destination_drive", out _) && !hasDestination)
            throw new InvalidDataException();
        RequireFileName(name);
        if (destination is not null) RequireFileName(destination);
        var components = args.GetProperty("components");
        if ((components.GetArrayLength() == 0 && ProtectedVolumeContainers.Contains(name)) ||
            (destination is not null && (hasDestination ? targetFolder : components).GetArrayLength() == 0 &&
             ProtectedVolumeContainers.Contains(destination)))
            throw new NativeFailure("file_scope");
        var drive = Text(args, "drive", 1);
        var otherDrive = args.TryGetProperty("destination_drive", out var letter) ? letter.GetString() : drive;
        using var parent = PinManagedDirectory(drive, components,
            action == "mkdir" ? AddDirectory : 0, job.Expires);
        if (action == "mkdir")
        {
            await AuthorizeFileCommit(root, token, job, "change-commit", stop);
            EnsureJobCurrent(job.Expires);
            using var created = OpenFileRelative(parent.Handle, name, ReadAttributes, directory: true, create: true);
            return new { changed = true };
        }

        // Open the source metadata before asking for operation-specific rights.
        // Keep it pinned and compare identity after opening the operation handle.
        using var metadata = OpenFileRelative(parent.Handle, name, ReadAttributes, share: 7);
        var observed = InspectManagedFile(metadata);
        var isDirectory = ((FileAttributes)observed.Attributes & FileAttributes.Directory) != 0;
        var destinationAccess = isDirectory ? AddDirectory : WriteData;
        using var other = action == "rename"
            ? PinManagedDirectory(drive, components, destinationAccess, job.Expires)
            : hasDestination ? PinManagedDirectory(otherDrive, targetFolder, destinationAccess, job.Expires) : null;
        var crossVolume = hasDestination && InspectManagedFile(other!.Handle).Volume != observed.Volume;
        using var entry = OpenFileRelative(parent.Handle, name,
            ManagedSourceAccess(action, isDirectory, recursive, crossVolume));
        var info = InspectManagedFile(entry);
        if (info.Volume != observed.Volume || info.IndexHigh != observed.IndexHigh || info.IndexLow != observed.IndexLow)
            throw new NativeFailure("file_changed");
        metadata.Dispose();
        if (other is not null && other.Contains(info)) throw new NativeFailure("file_conflict");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        var budget = new FileTreeBudget(Number(args, "limit", 1, 4L * 1024 * 1024 * 1024) ??
            64L * 1024 * 1024, deadline.Token);
        if (action == "rename" || action == "move" && !crossVolume)
        {
            using var scanned = ReadManagedTree(entry, name, delete: false, copy: false, budget);
            scanned.ReleaseChildren();
            await AuthorizeFileCommit(root, token, job, "change-commit", deadline.Token);
            budget.Check();
            RenameManagedFile(entry, other!.Handle, destination!);
            return new { changed = true };
        }
        if (isDirectory && !recursive)
        {
            if (action != "delete") throw new NativeFailure("file_unsupported");
            await AuthorizeFileCommit(root, token, job, "change-commit", deadline.Token);
            budget.Check();
            DeleteHandle(entry);
            return new { changed = true };
        }
        var deletesSource = action is "delete" or "move";
        using var source = ReadManagedTree(entry, name, deletesSource, action != "delete", budget);
        if (action == "delete")
        {
            await AuthorizeFileCommit(root, token, job, "change-commit", deadline.Token);
            try { source.Delete(budget); }
            catch (Exception error) when (source.Directory && error is NativeFailure or OperationCanceledException)
            {
                throw new NativeFailure("file_delete_incomplete");
            }
            return new { changed = true };
        }

        using var staged = CopyVerifiedTree(source, other!.Handle, $".yesdesk-{Guid.NewGuid():N}.part", budget);
        var descendantsClosed = false;
        try
        {
            VerifyManagedTree(source, staged, budget);
            await AuthorizeFileCommit(root, token, job, "change-commit", deadline.Token);
            budget.Check();
            // Windows can reject a directory rename while descendant handles are held.
            staged.CloseDescendants();
            descendantsClosed = true;
            RenameManagedFile(staged.Handle, other.Handle, destination!);
        }
        catch
        {
            if (descendantsClosed) staged.RollBackReopened(budget);
            else staged.RollBack();
            throw;
        }
        if (deletesSource)
        {
            try
            {
                // Reopen the published objects under the same directory handle,
                // pin them, and verify bytes again before deleting the source.
                using var verified = ReopenPublishedTree(staged, staged.Handle, budget, ownsHandle: false);
                VerifyManagedTree(source, verified, budget);
                await AuthorizeFileCommit(root, token, job, "move-delete", deadline.Token);
                source.Delete(budget);
            }
            catch (Exception error) when (error is NativeFailure or IOException or OperationCanceledException)
            {
                // Publication already succeeded. Preserve the copy and report
                // that source deletion has not been fully confirmed.
                throw new NativeFailure("file_move_incomplete");
            }
        }
        return new { changed = true };
    }

    private static HttpClient NewFileHttpClient() =>
        WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle, () =>
            new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
            {
                Timeout = Timeout.InfiniteTimeSpan,
            });

    private static Task<HttpResponseMessage> SendFileRequest(HttpClient client, HttpRequestMessage request,
        CancellationToken stop) =>
        WindowsIdentity.RunImpersonatedAsync(SafeAccessTokenHandle.InvalidHandle,
            () => client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, stop));

    private static async Task AuthorizeFileCommit(Uri root, string token, NativeJobs.Job job,
        string route, CancellationToken stop)
    {
        if (root.Scheme != Uri.UriSchemeHttps) throw new InvalidDataException();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stop);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        using var client = NewFileHttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(root, $"jobs/{job.Id}/{route}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Add("X-Yesdesk-Job-Nonce", job.Nonce);
        using var response = await SendFileRequest(client, request, deadline.Token);
        if (response.StatusCode != HttpStatusCode.OK) throw new NativeFailure("file_transfer");
        stop.ThrowIfCancellationRequested();
    }

    private static async Task<object> TransferManagedFile(Uri root, string token,
        NativeJobs.Job job, CancellationToken stop)
    {
        var args = Arguments(job.Arguments, "drive", "components", "direction", "name", "size", "sha256", "overwrite", "expected_sha256", "limit", "operator_context");
        var limit = Number(args, "limit", 1, 4L * 1024 * 1024 * 1024) ?? 64L * 1024 * 1024;
        if (root.Scheme != Uri.UriSchemeHttps) throw new InvalidDataException();
        using var client = NewFileHttpClient();
        var direction = Text(args, "direction", 8);
        var overwrite = args.TryGetProperty("overwrite", out var replace) && replace.GetBoolean();
        var name = Text(args, "name", 240);
        RequireFileName(name);
        if (direction is not ("upload" or "download")) throw new InvalidDataException();
        using var parent = PinManagedDirectory(Text(args, "drive", 1), args.GetProperty("components"),
            direction == "upload" ? WriteData : 0, job.Expires);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        // The signed job must start promptly. Its streaming budget stays
        // inside the existing machine lease and the API rechecks it at commit.
        timeout.CancelAfter(TimeSpan.FromSeconds(75));
        HttpRequestMessage Request(HttpMethod method, string action)
        {
            var request = new HttpRequestMessage(method, new Uri(root, $"jobs/{job.Id}/{action}"));
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            request.Headers.Add("X-Yesdesk-Job-Nonce", job.Nonce);
            return request;
        }

        EnsureJobCurrent(job.Expires);
        if (direction == "download")
        {
            using var handle = OpenFileRelative(parent.Handle, name, ReadAttributes | ReadData, directory: false);
            using var source = FileContent(handle, FileAccess.Read);
            if (source.Length > limit) throw new NativeFailure("file_too_large");
            using var request = Request(HttpMethod.Post, "download");
            request.Content = new StreamContent(source, 128 * 1024);
            request.Content.Headers.ContentLength = source.Length;
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using var response = await SendFileRequest(client, request, timeout.Token);
            if (response.StatusCode != HttpStatusCode.Created) throw new NativeFailure("file_transfer");
        }
        else
        {
            var size = Number(args, "size", 0, limit) ?? throw new InvalidDataException();
            var hex = Text(args, "sha256", 64);
            if (hex.Length != 64 || !hex.All(char.IsAsciiHexDigit)) throw new InvalidDataException();
            using var staging = OpenFileRelative(parent.Handle, $".yesdesk-{Guid.NewGuid():N}.part",
                ReadAttributes | WriteData | DeleteAccess, directory: false, create: true);
            var published = false;
            try
            {
                using var request = Request(HttpMethod.Get, "upload");
                using var response = await SendFileRequest(client, request, timeout.Token);
                if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength != size)
                    throw new NativeFailure("file_transfer");
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await using (var output = FileContent(staging, FileAccess.Write))
                {
                    await using var input = await response.Content.ReadAsStreamAsync(timeout.Token);
                    var buffer = new byte[128 * 1024];
                    var received = 0L;
                    int count;
                    while ((count = await input.ReadAsync(buffer, timeout.Token)) != 0)
                    {
                        received += count;
                        if (received > size) throw new NativeFailure("file_transfer");
                        hash.AppendData(buffer.AsSpan(0, count));
                        await output.WriteAsync(buffer.AsMemory(0, count), timeout.Token);
                    }
                    if (received != size || !CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(),
                        Convert.FromHexString(hex))) throw new NativeFailure("file_transfer");
                    output.Flush(flushToDisk: true);
                }
                await AuthorizeFileCommit(root, token, job, "upload-commit", timeout.Token);
                if (overwrite)
                    CheckManagedReplacement(parent.Handle, name, args.TryGetProperty("expected_sha256", out var expected)
                        ? expected.GetString() : null);
                RenameManagedFile(staging, parent.Handle, name, overwrite);
                published = true;
            }
            finally
            {
                if (!published)
                {
                    try { DeleteHandle(staging); }
                    catch (NativeFailure) { }
                }
            }
        }
        return new { transferred = true };
    }

    private static void CheckManagedReplacement(SafeFileHandle parent, string name, string? expected)
    {
        using var entry = OpenFileRelative(parent, name, ReadAttributes | (expected is null ? 0 : ReadData),
            directory: false);
        if (expected is null) return;
        if (expected.Length != 64 || !expected.All(char.IsAsciiHexDigit))
            throw new InvalidDataException();
        using var source = FileContent(entry, FileAccess.Read);
        if (source.Length > 10 * 1024 * 1024 || !CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(source), Convert.FromHexString(expected)))
            throw new NativeFailure("file_changed");
    }

    private static FileStream FileContent(SafeFileHandle handle, FileAccess access) =>
        new(new SafeFileHandle(handle.DangerousGetHandle(), ownsHandle: false), access);

    private sealed class FileTreeBudget(long bytes, CancellationToken stop)
    {
        private int entries;
        private long remaining = bytes;
        public void Check() => stop.ThrowIfCancellationRequested();
        public void Add(long size, int depth)
        {
            Check();
            if (++entries > 1024 || depth > 32 || size < 0 || size > remaining)
                throw new NativeFailure("file_tree_limit");
            remaining -= size;
        }
    }

    private sealed class ManagedTree(SafeFileHandle handle, string name, bool directory,
        bool ownsHandle = true) : IDisposable
    {
        public SafeFileHandle Handle { get; } = handle;
        public string Name { get; } = name;
        public bool Directory { get; } = directory;
        public ManagedFileInfo Identity { get; } = InspectManagedFile(handle);
        public byte[]? Digest { get; set; }
        public List<ManagedTree> Children { get; } = [];

        public void Delete(FileTreeBudget budget)
        {
            foreach (var child in Children) child.Delete(budget);
            budget.Check();
            DeleteHandle(Handle);
            Handle.Dispose();
        }

        public void RollBack()
        {
            foreach (var child in Children) child.RollBack();
            try { DeleteHandle(Handle); }
            catch (NativeFailure) { }
            finally { Handle.Dispose(); }
        }

        public void CloseDescendants()
        {
            foreach (var child in Children)
            {
                child.CloseDescendants();
                child.Handle.Dispose();
            }
        }

        public void RollBackReopened(FileTreeBudget budget)
        {
            try
            {
                using var bound = ReopenPublishedTree(this, Handle, budget, ownsHandle: false, delete: true);
                bound.RollBack();
            }
            catch (Exception error) when (error is NativeFailure or IOException or OperationCanceledException)
            {
                // A failed cleanup must never delete an unexpected replacement.
            }
        }

        public void ReleaseChildren()
        {
            foreach (var child in Children) child.Dispose();
            Children.Clear();
        }

        public void Dispose()
        {
            ReleaseChildren();
            if (ownsHandle) Handle.Dispose();
        }
    }

    private static ManagedTree ReadManagedTree(SafeFileHandle handle, string name, bool delete, bool copy,
        FileTreeBudget budget, int depth = 0)
    {
        var info = InspectManagedFile(handle);
        var directory = ((FileAttributes)info.Attributes & FileAttributes.Directory) != 0;
        var size = ((long)info.SizeHigh << 32) | info.SizeLow;
        budget.Add(directory || !copy ? 0 : size, depth);
        if (copy && !directory) RequireSingleManagedStream(handle);
        var node = new ManagedTree(handle, name, directory);
        try
        {
            if (directory)
            {
                foreach (var entry in EnumerateManagedDirectory(handle))
                {
                    budget.Check();
                    if (!entry.Readable) throw new NativeFailure("file_scope");
                    var child = OpenFileRelative(handle, entry.Name, ReadAttributes |
                        (entry.Directory || copy ? ReadData : 0) | (delete ? DeleteAccess : 0));
                    try
                    {
                        node.Children.Add(ReadManagedTree(child, entry.Name, delete, copy, budget, depth + 1));
                    }
                    catch
                    {
                        child.Dispose();
                        throw;
                    }
                }
            }
            return node;
        }
        catch
        {
            node.Dispose();
            throw;
        }
    }

    private static ManagedTree CopyVerifiedTree(ManagedTree source, SafeFileHandle destination,
        string name, FileTreeBudget budget)
    {
        budget.Check();
        var output = OpenFileRelative(destination, name, DeleteAccess | ReadAttributes |
            (source.Directory ? ReadData | WriteData | AddDirectory : ReadData | WriteData),
            directory: source.Directory, create: true);
        var node = new ManagedTree(output, name, source.Directory);
        try
        {
            if (source.Directory)
            {
                foreach (var item in source.Children)
                    node.Children.Add(CopyVerifiedTree(item, output, item.Name, budget));
            }
            else
            {
                using var input = FileContent(source.Handle, FileAccess.Read);
                using var target = FileContent(output, FileAccess.ReadWrite);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[128 * 1024];
                int read;
                while ((read = input.Read(buffer)) != 0)
                {
                    budget.Check();
                    hash.AppendData(buffer.AsSpan(0, read));
                    target.Write(buffer, 0, read);
                }
                target.Flush(flushToDisk: true);
                if (target.Length != input.Length) throw new NativeFailure("file_integrity");
                target.Position = 0;
                var expected = hash.GetHashAndReset();
                node.Digest = expected;
                while ((read = target.Read(buffer)) != 0)
                {
                    budget.Check();
                    hash.AppendData(buffer.AsSpan(0, read));
                }
                if (!CryptographicOperations.FixedTimeEquals(expected, hash.GetHashAndReset()))
                    throw new NativeFailure("file_integrity");
            }
            return node;
        }
        catch
        {
            node.RollBack();
            throw;
        }
    }

    private static ManagedTree ReopenPublishedTree(ManagedTree manifest, SafeFileHandle handle, FileTreeBudget budget,
        bool ownsHandle, bool delete = false)
    {
        budget.Check();
        var result = new ManagedTree(handle, manifest.Name, manifest.Directory, ownsHandle);
        try
        {
            var identity = result.Identity;
            if (ownsHandle && (identity.Volume != manifest.Identity.Volume || identity.IndexHigh != manifest.Identity.IndexHigh ||
                identity.IndexLow != manifest.Identity.IndexLow))
                throw new NativeFailure("file_integrity");
            if (manifest.Directory)
            {
                foreach (var item in manifest.Children)
                {
                    var child = OpenFileRelative(handle, item.Name, ReadAttributes | ReadData |
                        (delete ? DeleteAccess : 0), directory: item.Directory);
                    try { result.Children.Add(ReopenPublishedTree(item, child, budget, ownsHandle: true, delete)); }
                    catch
                    {
                        child.Dispose();
                        throw;
                    }
                }
            }
            else if (!delete)
            {
                using var stream = FileContent(handle, FileAccess.Read);
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var buffer = new byte[128 * 1024];
                int read;
                while ((read = stream.Read(buffer)) != 0)
                {
                    budget.Check();
                    hash.AppendData(buffer.AsSpan(0, read));
                }
                if (manifest.Digest is null || !CryptographicOperations.FixedTimeEquals(
                    manifest.Digest, hash.GetHashAndReset()))
                    throw new NativeFailure("file_integrity");
            }
            return result;
        }
        catch
        {
            result.Dispose();
            throw;
        }
    }

    private static void VerifyManagedTree(ManagedTree source, ManagedTree copy, FileTreeBudget budget)
    {
        budget.Check();
        if (!source.Directory)
        {
            RequireSingleManagedStream(source.Handle);
            return;
        }
        var entries = EnumerateManagedDirectory(copy.Handle).Take(copy.Children.Count + 1)
            .Select(item => item.Name).ToHashSet(StringComparer.Ordinal);
        if (entries.Count != copy.Children.Count || copy.Children.Any(item => !entries.Contains(item.Name)))
            throw new NativeFailure("file_integrity");
        for (var index = 0; index < source.Children.Count; index++)
            VerifyManagedTree(source.Children[index], copy.Children[index], budget);
    }

    private static void RequireSingleManagedStream(SafeFileHandle handle)
    {
        if (!ReadVolumeFeatures(handle, IntPtr.Zero, 0, IntPtr.Zero, IntPtr.Zero,
            out var features, IntPtr.Zero, 0))
            throw new NativeFailure("file_unsupported");
        if ((features & 0x00040000) == 0) return; // FILE_NAMED_STREAMS
        // Copying only the unnamed stream before a cross-volume delete would
        // discard named NTFS streams. Fail closed if there are additional streams.
        var data = Marshal.AllocHGlobal(4096);
        try
        {
            if (!ReadManagedInfoBuffer(handle, 7, data, 4096))
            {
                var error = Marshal.GetLastWin32Error();
                var info = InspectManagedFile(handle);
                if (error is 18 or 38 && info.SizeHigh == 0 && info.SizeLow == 0) return;
                throw new NativeFailure("file_unsupported");
            }
            if (Marshal.ReadInt32(data) != 0 || Marshal.ReadInt32(data, 4) != 14 ||
                !string.Equals(Marshal.PtrToStringUni(data + 24, 7), "::$DATA", StringComparison.Ordinal))
                throw new NativeFailure("file_unsupported");
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    private static void DeleteHandle(SafeFileHandle file)
    {
        byte delete = 1;
        if (!SetManagedFileDisposition(file, 4, ref delete, 1)) ThrowManagedWin32();
    }

    private static void RenameManagedFile(SafeFileHandle source, SafeFileHandle destinationDirectory, string destination,
        bool overwrite = false)
    {
        // FILE_RENAME_INFORMATION, with a relative name and a directory handle.
        var name = Encoding.Unicode.GetBytes(destination);
        var offset = IntPtr.Size * 2;
        var buffer = new byte[offset + sizeof(int) + name.Length + sizeof(char)];
        buffer[0] = overwrite ? (byte)1 : (byte)0;
        if (IntPtr.Size == 8)
            BitConverter.GetBytes(destinationDirectory.DangerousGetHandle().ToInt64()).CopyTo(buffer, IntPtr.Size);
        else
            BitConverter.GetBytes(destinationDirectory.DangerousGetHandle().ToInt32()).CopyTo(buffer, IntPtr.Size);
        BitConverter.GetBytes(name.Length).CopyTo(buffer, offset);
        name.CopyTo(buffer, offset + sizeof(int));
        CheckManagedStatus(SetNtFileInformation(source, out _, buffer, (uint)buffer.Length, 10));
        GC.KeepAlive(destinationDirectory);
    }

    private static IEnumerable<FileEntry> EnumerateManagedDirectory(SafeFileHandle directory)
    {
        const int length = 64 * 1024;
        var data = Marshal.AllocHGlobal(length);
        try
        {
            var restart = true;
            while (true)
            {
                if (!ReadManagedInfoBuffer(directory, restart ? 15 : 14, data, length))
                {
                    if (Marshal.GetLastWin32Error() is 18 or 38) yield break;
                    ThrowManagedWin32();
                }
                restart = false;
                for (var offset = 0; ;)
                {
                    const int nameOffset = 68;
                    if (offset > length - nameOffset) throw new NativeFailure("file_scope");
                    var entry = data + offset;
                    var size = Marshal.ReadInt32(entry, 60);
                    var next = Marshal.ReadInt32(entry);
                    if (size <= 0 || (size & 1) != 0 || size > length - offset - nameOffset ||
                        next != 0 && (next < nameOffset + size || next > length - offset))
                        throw new NativeFailure("file_scope");
                    var name = Marshal.PtrToStringUni(entry + nameOffset, size / 2)!;
                    if (name is not ("." or ".."))
                        yield return new(name, (FileAttributes)Marshal.ReadInt32(entry, 56),
                            Marshal.ReadInt64(entry, 40), Marshal.ReadInt64(entry, 24));
                    if (next == 0) break;
                    offset += next;
                }
            }
        }
        finally { Marshal.FreeHGlobal(data); }
    }

    private static SafeFileHandle OpenVolume(DriveInfo drive, uint access)
    {
        if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable) || !drive.IsReady ||
            drive.Name is not { Length: 3 } || drive.Name[0] is < 'A' or > 'Z' ||
            drive.DriveFormat is not ("NTFS" or "ReFS" or "FAT" or "FAT32" or "exFAT"))
            throw new NativeFailure("file_scope");

        // Match a mounted local block volume. Device aliases and SUBST are
        // excluded before any open. Use the resolved kernel volume as the root.
        var target = new StringBuilder(512);
        const string prefix = @"\Device\HarddiskVolume";
        if (ReadDriveMapping(drive.Name[..2], target, target.Capacity) == 0)
            throw new NativeFailure("file_scope");
        var mapping = target.ToString();
        if (!mapping.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ||
            mapping.Length <= prefix.Length || !mapping[prefix.Length..].All(char.IsAsciiDigit))
            throw new NativeFailure("file_scope");
        return OpenFileRelative(null, mapping + @"\", access, directory: true, share: 3);
    }

    private static SafeFileHandle OpenFileRelative(SafeFileHandle? parent, string name, uint access,
        bool? directory = null, bool create = false, uint share = ShareRead)
    {
        var text = Marshal.StringToHGlobalUni(name);
        var ptr = Marshal.AllocHGlobal(Marshal.SizeOf<ManagedUnicodeString>());
        try
        {
            Marshal.StructureToPtr(new ManagedUnicodeString
            {
                Length = checked((ushort)(name.Length * sizeof(char))),
                MaximumLength = checked((ushort)((name.Length + 1) * sizeof(char))),
                Buffer = text,
            }, ptr, false);
            var attributes = new ManagedObjectAttributes
            {
                Length = Marshal.SizeOf<ManagedObjectAttributes>(),
                RootDirectory = parent?.DangerousGetHandle() ?? IntPtr.Zero,
                ObjectName = ptr,
                Attributes = 0x1040, // OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE
            };
            var options = 0x00200020u; // FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT
            if (directory is true) options |= 1;
            if (directory is false) options |= 0x40;
            var status = OpenNtFile(out var file, access | 0x00100000u, ref attributes, out _, IntPtr.Zero,
                0, share, create ? 2u : 1u, options, IntPtr.Zero, 0);
            try
            {
                CheckManagedStatus(status);
                InspectManagedFile(file);
                return file;
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }
        finally
        {
            GC.KeepAlive(parent);
            Marshal.FreeHGlobal(ptr);
            Marshal.FreeHGlobal(text);
        }
    }

    private static ManagedFileInfo InspectManagedFile(SafeFileHandle file)
    {
        if (file.IsInvalid || !ReadManagedFileInfo(file, out var info) ||
            ((FileAttributes)info.Attributes & BlockedAttributes) != 0 ||
            ((FileAttributes)info.Attributes & FileAttributes.Directory) == 0 && info.Links != 1)
            throw new NativeFailure("file_scope");
        return info;
    }

    private static void CheckManagedStatus(int status)
    {
        if (status >= 0) return;
        // STATUS_REPARSE_POINT_ENCOUNTERED
        if (status == unchecked((int)0xC000050B)) throw new NativeFailure("file_scope");
        ThrowManagedWin32((int)ManagedStatusToWin32(status));
    }

    private static void ThrowManagedWin32(int? error = null)
    {
        var windowsError = error ?? Marshal.GetLastWin32Error();
        throw new NativeFailure(windowsError switch
        {
            2 or 3 => "not_found",
            5 => "windows_permission",
            32 or 33 => "file_in_use",
            80 or 183 => "file_conflict",
            145 => "file_not_empty",
            _ => "operation_failed",
        }, windowsError > 0 ? windowsError : null);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ManagedUnicodeString
    {
        public ushort Length, MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ManagedObjectAttributes
    {
        public int Length;
        public IntPtr RootDirectory, ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor, SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ManagedIoStatus
    {
        public IntPtr Status, Information;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ManagedFileInfo
    {
        public uint Attributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("ntdll.dll", EntryPoint = "NtCreateFile", ExactSpelling = true)]
    private static extern int OpenNtFile(out SafeFileHandle file, uint access, ref ManagedObjectAttributes attributes,
        out ManagedIoStatus ioStatus, IntPtr allocationSize, uint fileAttributes, uint share, uint disposition,
        uint options, IntPtr extendedAttributes, uint extendedLength);

    [DllImport("ntdll.dll", EntryPoint = "NtSetInformationFile", ExactSpelling = true)]
    private static extern int SetNtFileInformation(SafeFileHandle file, out ManagedIoStatus ioStatus,
        byte[] information, uint length, int informationClass);

    [DllImport("ntdll.dll", EntryPoint = "RtlNtStatusToDosError", ExactSpelling = true)]
    private static extern uint ManagedStatusToWin32(int status);

    [DllImport("kernel32.dll", EntryPoint = "GetVolumeInformationByHandleW", ExactSpelling = true)]
    private static extern bool ReadVolumeFeatures(SafeFileHandle file, IntPtr volumeName, uint nameLength,
        IntPtr serial, IntPtr maximumComponent, out uint flags, IntPtr fileSystemName, uint fileSystemNameLength);

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandle", ExactSpelling = true)]
    private static extern bool ReadManagedFileInfo(SafeFileHandle handle, out ManagedFileInfo info);

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetManagedFileDisposition(SafeFileHandle handle, int informationClass, ref byte info, uint size);

    [DllImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ReadDriveMapping(string name, StringBuilder target, int capacity);

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true, SetLastError = true)]
    private static extern bool ReadManagedInfoBuffer(SafeFileHandle handle, int informationClass, IntPtr buffer, uint size);
}
