using System.Net;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

static partial class NativeOperations
{
    private const string ManagedFilesDirectory = "YESDeskFiles";
    private const FileAttributes DirectoryAttributes = FileAttributes.Directory | FileAttributes.ReparsePoint;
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

    private static object ListManagedFiles(JsonElement args, long expires)
    {
        if (!args.TryGetProperty("drive", out var driveNode))
        {
            if (args.TryGetProperty("components", out _)) throw new InvalidDataException();
            var drives = new List<string>();
            foreach (var drive in DriveInfo.GetDrives())
            {
                EnsureJobCurrent(expires);
                if (!ProcessField(() => IsManagedDrive(drive))) continue;
                try
                {
                    using var volume = OpenManagedDirectory(@"\\?\" + drive.Name, false);
                    using var root = OpenManagedDirectory(@"\\?\" + Path.Combine(drive.Name, ManagedFilesDirectory), true);
                    drives.Add(drive.Name[..1]);
                }
                catch (NativeFailure) { }
                catch (Exception error) when (MissingProcessData(error)) { }
            }
            return new { drives };
        }

        using var directory = PinManagedDirectory(driveNode.GetString(), args.GetProperty("components"), expires);
        var path = directory.Path;
        var entries = new List<object>();
        var scanned = 0;
        var truncated = false;
        foreach (var entry in new DirectoryInfo(path).EnumerateFileSystemInfos())
        {
            EnsureJobCurrent(expires);
            if (scanned++ == 4096 || entries.Count == 512)
            {
                truncated = true;
                break;
            }
            if (!ValidManagedFileComponent(entry.Name) ||
                (entry.Attributes & FileAttributes.ReparsePoint) != 0)
                continue;
            entries.Add(new
            {
                name = entry.Name,
                directory = entry is DirectoryInfo,
                size = entry is FileInfo file ? file.Length : (long?)null,
                modified = Stamp(entry.LastWriteTimeUtc),
            });
        }
        return new { entries, truncated };
    }

    private sealed class ManagedDirectory(string path, List<SafeFileHandle> pins) : IDisposable
    {
        public string Path => path;
        public void Dispose()
        {
            for (var index = pins.Count - 1; index >= 0; index--) pins[index].Dispose();
        }
    }

    private static ManagedDirectory PinManagedDirectory(string? drive, JsonElement components, long expires)
    {
        if (drive is not { Length: 1 } || drive[0] is < 'A' or > 'Z' ||
            components.ValueKind != JsonValueKind.Array || components.GetArrayLength() > 32)
            throw new InvalidDataException();
        var segments = components.EnumerateArray().Select(part => part.GetString()).ToArray();
        if (segments.Any(name => !ValidManagedFileComponent(name)) ||
            segments.Sum(name => name!.Length + 1) > 4000)
            throw new InvalidDataException();
        var local = new DriveInfo(drive + @":\");
        if (!IsManagedDrive(local)) throw new NativeFailure("file_scope");
        var pins = new List<SafeFileHandle>();
        var path = @"\\?\" + local.Name;
        try
        {
            pins.Add(OpenManagedDirectory(path, false));
            path = Path.Combine(path, ManagedFilesDirectory);
            pins.Add(OpenManagedDirectory(path, true));
            foreach (var name in segments)
            {
                EnsureJobCurrent(expires);
                path = Path.Combine(path, name!);
                pins.Add(OpenManagedDirectory(path, true));
            }
            return new(path, pins);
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

    private static object ChangeManagedFile(JsonElement args, long expires)
    {
        var action = Text(args, "action", 8);
        var name = Text(args, "name", 240);
        var destination = args.TryGetProperty("destination", out var target) ? target.GetString() : null;
        var hasDestinationFolder = args.TryGetProperty("destination_components", out var targetFolder);
        if (!ValidManagedFileAction(action, name, destination) ||
            hasDestinationFolder != (action is "copy" or "move"))
            throw new InvalidDataException();

        var drive = Text(args, "drive", 1);
        using var parent = PinManagedDirectory(drive, args.GetProperty("components"), expires);
        var source = Path.Combine(parent.Path, name);
        EnsureJobCurrent(expires);
        if (action == "mkdir")
        {
            if (!CreateManagedDirectory(source, IntPtr.Zero)) ThrowManagedWin32();
            return new { changed = true };
        }

        // Bind validation and deletion/rename to the same file object. For a
        // copy, pin the source while reading and publish only a complete file.
        var access = 0x00020080u | (action == "copy" ? 0x80000000u : 0x00010000u);
        using var entry = OpenManagedPath(source, access, 1, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (entry.IsInvalid) ThrowManagedWin32();
        if (!ReadManagedFileInfo(entry, out var info) ||
            ((FileAttributes)info.Attributes & FileAttributes.ReparsePoint) != 0 ||
            (info.Attributes & (uint)FileAttributes.Directory) == 0 && info.Links != 1 ||
            !TrustedManagedDirectory(entry))
            throw new NativeFailure("file_scope");

        if (action == "delete")
        {
            EnsureJobCurrent(expires);
            byte delete = 1;
            if (!SetManagedFileDisposition(entry, 4, ref delete, 1)) ThrowManagedWin32();
            return new { changed = true };
        }

        using var other = hasDestinationFolder ? PinManagedDirectory(drive, targetFolder, expires) : null;
        var output = Path.Combine(other?.Path ?? parent.Path, destination!);
        if (string.Equals(source, output, StringComparison.OrdinalIgnoreCase))
            throw new NativeFailure("file_conflict");
        EnsureJobCurrent(expires);
        if (action == "copy")
        {
            if ((info.Attributes & (uint)FileAttributes.Directory) != 0)
                throw new NativeFailure("file_unsupported");
            CopyManagedFile(entry, other!.Path, output, expires);
        }
        else
        {
            RenameManagedFile(entry, output);
        }
        return new { changed = true };
    }

    internal static async Task<object> TransferManagedFile(Uri root, string token,
        NativeJobs.Job job, CancellationToken stop)
    {
        var args = Arguments(job.Arguments, "drive", "components", "direction", "name", "size", "sha256", "overwrite", "expected_sha256", "limit");
        var limit = Number(args, "limit", 1, 4L * 1024 * 1024 * 1024) ?? 64L * 1024 * 1024;
        if (root.Scheme != Uri.UriSchemeHttps) throw new InvalidDataException();
        using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = Timeout.InfiniteTimeSpan,
        };
        var direction = Text(args, "direction", 8);
        var overwrite = args.TryGetProperty("overwrite", out var replace) && replace.GetBoolean();
        var name = Text(args, "name", 240);
        if (!ValidManagedFileComponent(name) || direction is not ("upload" or "download"))
            throw new InvalidDataException();
        using var parent = PinManagedDirectory(Text(args, "drive", 1), args.GetProperty("components"), job.Expires);
        var path = Path.Combine(parent.Path, name);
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
            using var handle = OpenManagedPath(path, 0x80020080u, 1, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
            if (handle.IsInvalid) ThrowManagedWin32();
            if (!ReadManagedFileInfo(handle, out var info) || info.Links != 1 ||
                ((FileAttributes)info.Attributes & DirectoryAttributes) != 0 ||
                !TrustedManagedDirectory(handle))
                throw new NativeFailure("file_scope");
            using var source = new FileStream(handle, FileAccess.Read);
            if (source.Length > limit) throw new NativeFailure("file_too_large");
            using var request = Request(HttpMethod.Post, "download");
            request.Content = new StreamContent(source, 128 * 1024);
            request.Content.Headers.ContentLength = source.Length;
            request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (response.StatusCode != HttpStatusCode.Created) throw new NativeFailure("file_transfer");
        }
        else
        {
            var size = Number(args, "size", 0, limit) ?? throw new InvalidDataException();
            var hex = Text(args, "sha256", 64);
            if (hex.Length != 64 || !hex.All(char.IsAsciiHexDigit)) throw new InvalidDataException();
            var staging = Path.Combine(parent.Path, $".yesdesk-{Guid.NewGuid():N}.part");
            var created = false;
            try
            {
                using var request = Request(HttpMethod.Get, "upload");
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                if (response.StatusCode != HttpStatusCode.OK || response.Content.Headers.ContentLength != size)
                    throw new NativeFailure("file_transfer");
                using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                await using (var output = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                    128 * 1024, FileOptions.Asynchronous))
                {
                    created = true;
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
                    await output.FlushAsync(timeout.Token);
                }
                using var authorize = Request(HttpMethod.Post, "upload-commit");
                using var permit = await client.SendAsync(authorize, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                if (permit.StatusCode != HttpStatusCode.OK) throw new NativeFailure("file_transfer");
                timeout.Token.ThrowIfCancellationRequested();
                if (overwrite)
                    CheckManagedReplacement(path, args.TryGetProperty("expected_sha256", out var expected)
                        ? expected.GetString() : null);
                try { File.Move(staging, path, overwrite); }
                catch (IOException error) when ((error.HResult & 0xFFFF) is 80 or 183)
                { throw new NativeFailure("file_conflict"); }
            }
            finally
            {
                if (created)
                {
                    try { File.Delete(staging); }
                    catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
                }
            }
        }
        return new { transferred = true };
    }

    private static void CheckManagedReplacement(string path, string? expected)
    {
        var access = expected is null ? 0x00020080u : 0x80020080u;
        using var entry = OpenManagedPath(path, access, 1, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (entry.IsInvalid) ThrowManagedWin32();
        if (!ReadManagedFileInfo(entry, out var info) || info.Links != 1 ||
            ((FileAttributes)info.Attributes & DirectoryAttributes) != 0 ||
            !TrustedManagedDirectory(entry))
            throw new NativeFailure("file_scope");
        if (expected is null) return;
        if (expected.Length != 64 || !expected.All(char.IsAsciiHexDigit))
            throw new InvalidDataException();
        using var source = new FileStream(entry, FileAccess.Read);
        if (source.Length > 10 * 1024 * 1024 || !CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(source), Convert.FromHexString(expected)))
            throw new NativeFailure("file_changed");
    }

    private static void CopyManagedFile(SafeFileHandle source, string directory, string destination, long expires)
    {
        const long limit = 64L * 1024 * 1024;
        using var input = new FileStream(source, FileAccess.Read);
        if (input.Length > limit) throw new NativeFailure("file_unsupported");
        var staging = Path.Combine(directory, $".yesdesk-{Guid.NewGuid():N}.part");
        var created = false;
        try
        {
            using (var output = new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                created = true;
                var buffer = new byte[128 * 1024];
                int read;
                while ((read = input.Read(buffer)) != 0)
                {
                    EnsureJobCurrent(expires);
                    output.Write(buffer, 0, read);
                }
                output.Flush(flushToDisk: true);
            }
            EnsureJobCurrent(expires);
            try { File.Move(staging, destination); }
            catch (IOException error) when ((error.HResult & 0xFFFF) is 80 or 183)
            { throw new NativeFailure("file_conflict"); }
        }
        finally
        {
            if (created)
            {
                try { File.Delete(staging); }
                catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
            }
        }
    }

    private static void RenameManagedFile(SafeFileHandle source, string destination)
    {
        var name = Encoding.Unicode.GetBytes(destination);
        // FILE_RENAME_INFO begins with ReplaceIfExists=FALSE and a null
        // RootDirectory, followed by the byte length and an absolute name.
        var offset = IntPtr.Size * 2;
        var buffer = new byte[offset + sizeof(int) + name.Length + sizeof(char)];
        BitConverter.GetBytes(name.Length).CopyTo(buffer, offset);
        name.CopyTo(buffer, offset + sizeof(int));
        if (!SetManagedFileName(source, 3, buffer, (uint)buffer.Length)) ThrowManagedWin32();
    }

    private static void ThrowManagedWin32()
    {
        throw new NativeFailure(Marshal.GetLastWin32Error() switch
        {
            2 or 3 => "not_found",
            5 or 32 => "windows_permission",
            80 or 183 => "file_conflict",
            145 => "file_not_empty",
            _ => "operation_failed",
        });
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ManagedFileInfo
    {
        public uint Attributes;
        public uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateDirectoryW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateManagedDirectory(string path, IntPtr security);

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandle", ExactSpelling = true)]
    private static extern bool ReadManagedFileInfo(SafeFileHandle handle, out ManagedFileInfo info);

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetManagedFileDisposition(SafeFileHandle handle, int informationClass, ref byte info, uint size);

    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", ExactSpelling = true, SetLastError = true)]
    private static extern bool SetManagedFileName(SafeFileHandle handle, int informationClass, byte[] info, uint size);

    private static bool IsManagedDrive(DriveInfo drive)
    {
        if (drive.DriveType != DriveType.Fixed || !drive.IsReady ||
            !drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase) ||
            drive.Name is not { Length: 3 } || drive.Name[0] is < 'A' or > 'Z') return false;
        // A SUBST alias may be reported as a fixed drive as well.
        var target = new StringBuilder(512);
        const string prefix = @"\Device\HarddiskVolume";
        if (ReadDriveMapping(drive.Name[..2], target, target.Capacity) == 0) return false;
        var mapping = target.ToString();
        return mapping.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
            mapping.Length > prefix.Length && mapping[prefix.Length..].All(char.IsAsciiDigit);
    }

    private static SafeFileHandle OpenManagedDirectory(string path, bool requireTrustedAcl)
    {
        // Open the directory itself, without following reparse points. Keep
        // ancestors open without delete sharing so the walked path stays pinned.
        var handle = OpenManagedPath(path, 0x00020080, 1, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid || requireTrustedAcl && !TrustedManagedDirectory(handle) ||
                !ReadFileAttributes(handle, 9, out var tags, 8) ||
                ((FileAttributes)tags.Attributes & DirectoryAttributes) != FileAttributes.Directory)
                throw new NativeFailure("file_scope");
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    private static bool TrustedManagedDirectory(SafeFileHandle handle)
    {
        const uint ownerAndDacl = 5;
        var error = ReadManagedSecurity(handle, 1, ownerAndDacl, IntPtr.Zero, IntPtr.Zero,
            IntPtr.Zero, IntPtr.Zero, out var descriptor);
        if (error != 0 || descriptor == IntPtr.Zero) return false;
        try
        {
            var bytes = new byte[SecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            var acl = new RawSecurityDescriptor(bytes, 0);
            if (!TrustedWriter(acl.Owner) || acl.DiscretionaryAcl is null) return false;
            const uint genericWriteOrAll = 0x50000000;
            const FileSystemRights changes = FileSystemRights.Write | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership;
            foreach (GenericAce entry in acl.DiscretionaryAcl)
            {
                if (entry.AceFlags.HasFlag(AceFlags.InheritOnly)) continue;
                if (entry is not QualifiedAce rule) return false;
                if (rule.AceQualifier == AceQualifier.AccessAllowed &&
                    ((uint)rule.AccessMask & ((uint)changes | genericWriteOrAll)) != 0 &&
                    !TrustedWriter(rule.SecurityIdentifier)) return false;
            }
            return true;
        }
        finally { LocalFree(descriptor); }
    }

    [DllImport("advapi32.dll", EntryPoint = "GetSecurityInfo", ExactSpelling = true)]
    private static extern uint ReadManagedSecurity(SafeFileHandle handle, int type, uint information,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

    [DllImport("advapi32.dll", EntryPoint = "GetSecurityDescriptorLength", ExactSpelling = true)]
    private static extern int SecurityDescriptorLength(IntPtr descriptor);

    [StructLayout(LayoutKind.Sequential)]
    private struct FileAttributeTags
    {
        public uint Attributes;
        public uint ReparseTag;
    }

    [DllImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint ReadDriveMapping(string name, StringBuilder target, int capacity);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle OpenManagedPath(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "GetFileInformationByHandleEx", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadFileAttributes(SafeFileHandle handle, int informationClass,
        out FileAttributeTags tags, uint size);
}
