using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Win32;

static partial class NativeOperations
{
    private static readonly TimeSpan ConfirmationWindow = TimeSpan.FromSeconds(4);

    private static string Fingerprint(params string?[] fields) =>
        Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(fields))).ToLowerInvariant();

    private static string Target(JsonElement args)
    {
        var value = Text(args, "target", 64);
        return value.Length == 64 && value.All(char.IsAsciiHexDigitLower) ? value : throw new InvalidDataException();
    }

    private static object NetworkProbe(string operation, JsonElement args)
    {
        var target = Text(args, "target", 253);
        var scope = Text(args, "scope", 253);
        if (operation == "network_ping")
        {
            if (!IPAddress.TryParse(target, out var address) || !UsableProbeAddress(address) ||
                !IPNetwork.TryParse(scope, out var subnet) || subnet.PrefixLength == 0 || !subnet.Contains(address))
                throw new NativeFailure("network_scope");
            using var ping = new Ping();
            try
            {
                var reply = ping.Send(address, 2500);
                return new { target, status = reply.Status.ToString(), milliseconds = reply.Status == IPStatus.Success
                    ? reply.RoundtripTime : (long?)null };
            }
            catch (PingException) { return new { target, status = "ProbeFailed" }; }
        }

        if (!ValidDnsName(target) || !ValidDnsName(scope) ||
            !(target.Equals(scope, StringComparison.OrdinalIgnoreCase) ||
              target.EndsWith("." + scope, StringComparison.OrdinalIgnoreCase)))
            throw new NativeFailure("network_scope");
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        try
        {
            // The final dot prevents use of the workstation's DNS suffix search list.
            var addresses = Dns.GetHostAddressesAsync(target + ".", limit.Token).GetAwaiter().GetResult();
            return new { target, status = addresses.Length > 0 ? "Resolved" : "NoRecords",
                addresses = addresses.Select(value => value.ToString()).Distinct().Take(32).ToArray() };
        }
        catch (OperationCanceledException) { return new { target, status = "TimedOut", addresses = Array.Empty<string>() }; }
        catch (SocketException error) { return new { target, status = error.SocketErrorCode.ToString(), addresses = Array.Empty<string>() }; }
    }

    private static bool ValidDnsName(string name) =>
        name.Contains('.') && name.Split('.').All(label =>
            label.Length is > 0 and <= 63 && char.IsAsciiLetterOrDigit(label[0]) &&
            char.IsAsciiLetterOrDigit(label[^1]) && label.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '-'));

    private static bool UsableProbeAddress(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) || address.IsIPv4MappedToIPv6 ||
            address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return false;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return address.ScopeId == 0 && !address.IsIPv6Multicast && !address.IsIPv6LinkLocal;
        var bytes = address.GetAddressBytes();
        return bytes[0] is > 0 and < 224 && !(bytes[0] == 169 && bytes[1] == 254);
    }

    internal static string SessionTarget(Wts.Session session) => Fingerprint(
        session.SessionId.ToString(CultureInfo.InvariantCulture), session.Sid,
        session.LogonAt.ToFileTime().ToString(CultureInfo.InvariantCulture));

    private static void EnsureJobCurrent(long expires)
    {
        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= expires) throw new NativeFailure("timeout");
    }

    private static object ChangeSession(string operation, JsonElement args, long expires)
    {
        var id = (int)(Number(args, "session", 1, int.MaxValue) ?? throw new InvalidDataException());
        var target = Target(args);
        var message = operation == "session_notify" ? Text(args, "message", 400) : null;
        if (message is not null && (string.IsNullOrWhiteSpace(message) || message.Any(char.IsControl)) ||
            message is null && args.TryGetProperty("message", out _))
            throw new InvalidDataException();
        var session = ReadSession(id);
        if (session is null || SessionTarget(session) != target) throw new NativeFailure("target_changed");
        EnsureJobCurrent(expires);
        if (operation == "session_notify")
        {
            const string title = "YES Desk";
            if (session.State != "active") throw new NativeFailure("target_changed");
            if (!WTSSendMessage(IntPtr.Zero, id, title, title.Length * 2, message!, message!.Length * 2,
                0x40, 30, out _, false))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            return new { accepted = true };
        }
        if (operation == "session_lock")
        {
            if (session.State != "active" || session.Transport is not ("console" or "rdp"))
                throw new NativeFailure("target_changed");
            LockSession(session, target, expires);
            if (!Confirm(() => ReadSession(id) is { State: "locked" } current && SessionTarget(current) == target))
                throw new NativeFailure("result_unconfirmed");
            return new { changed = true };
        }
        if (operation == "session_disconnect" && (session.Transport != "rdp" || session.State is not ("active" or "locked")))
            throw new NativeFailure("target_changed");
        var accepted = operation == "session_disconnect"
            ? WTSDisconnectSession(IntPtr.Zero, id, false)
            : WTSLogoffSession(IntPtr.Zero, id, false);
        if (!accepted) throw new Win32Exception(Marshal.GetLastWin32Error());

        var confirmed = Confirm(() =>
        {
            var current = ReadSession(id);
            if (operation == "session_disconnect")
                return current is not null && SessionTarget(current) == target && current.State == "disconnected";
            return current is null || SessionTarget(current) != target;
        });
        if (!confirmed) throw new NativeFailure("result_unconfirmed");
        return new { changed = true };
    }

    private static void LockSession(Wts.Session session, string target, long expires)
    {
        if (!Wts.WTSQueryUserToken((uint)session.SessionId, out var token))
        {
            var error = Marshal.GetLastWin32Error();
            token?.Dispose();
            throw new Win32Exception(error);
        }
        using (token)
        using (var identity = new System.Security.Principal.WindowsIdentity(token.DangerousGetHandle()))
        {
            if (identity.User?.Value != session.Sid || ReadSession(session.SessionId) is not { State: "active" } current ||
                SessionTarget(current) != target)
                throw new NativeFailure("target_changed");
            var image = Environment.ProcessPath ?? throw new NativeFailure("operation_failed");
            var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>(), Desktop = @"winsta0\default" };
            var command = new System.Text.StringBuilder(QuoteInstallerArgument(image) + " --lock-interactive-session");
            EnsureJobCurrent(expires);
            if (!CreateProcessAsUser(token, image, command, IntPtr.Zero, IntPtr.Zero, false,
                    0x08000000, IntPtr.Zero, Environment.SystemDirectory, ref startup, out var child))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using var process = new Microsoft.Win32.SafeHandles.SafeProcessHandle(child.Process, ownsHandle: true);
            CloseHandle(child.Thread);
            if (WaitForSingleObject(process, 3000) != 0 ||
                !ReadMsiProcessExit(process, out var code) || code != 0)
                throw new NativeFailure("result_unconfirmed");
        }
    }

    // Only the interactive thread's own desktop can be locked by this Win32 API.
    [DllImport("user32.dll", EntryPoint = "LockWorkStation", ExactSpelling = true)]
    private static extern bool LockWorkStation();

    internal static bool LockInteractiveDesktop() => LockWorkStation();

    private static Wts.Session? ReadSession(int id) =>
        (Wts.Snapshot(id) ?? throw new NativeFailure("result_unconfirmed")).SingleOrDefault();

    private static bool Confirm(Func<bool> observed)
    {
        var timer = Stopwatch.StartNew();
        do
        {
            if (observed()) return true;
            Thread.Sleep(250);
        } while (timer.Elapsed < ConfirmationWindow);
        return false;
    }

    private sealed record PrintJob(string Printer, uint JobId, string? Status, string? Submitted, string? Target);

    private static PrintJob ReadPrintJob(ManagementObject row)
    {
        var name = row["Name"] as string ?? "";
        var id = ProcessNumber(row, "JobId") ?? 0;
        var submitted = row["TimeSubmitted"] as string;
        // The WMI key is printer name plus ID. An absent timestamp cannot distinguish reuse.
        var target = id > 0 && name.Length is > 0 and <= 256 && !name.StartsWith(@"\\") &&
            submitted is { Length: 25 } && !submitted.Contains('*')
            ? Fingerprint(name, id.ToString(CultureInfo.InvariantCulture), submitted) : null;
        var separator = name.LastIndexOf(',');
        var printer = separator < 0 ? name : name[..separator];
        return new(Bound(printer, 256)!, id, Bound(row["Status"] as string, 64), Bound(submitted, 32), target);
    }

    private static string? ReadDefaultPrinter()
    {
        var active = Wts.Snapshot()?.Where(session => session.State == "active").Take(2).ToArray();
        if (active is not { Length: 1 }) return null;
        using var defaults = Registry.Users.OpenSubKey(active[0].Sid + @"\Software\Microsoft\Windows NT\CurrentVersion\Windows");
        var device = defaults?.GetValue("Device") as string;
        var separator = device?.LastIndexOf(",winspool,", StringComparison.OrdinalIgnoreCase) ?? -1;
        return separator > 0 ? device![..separator] : null;
    }

    private static List<PrintJob> PrintJobs(out bool partial)
    {
        using var query = Query("SELECT Name,JobId,Status,TimeSubmitted FROM Win32_PrintJob");
        using var entries = query.Get();
        var jobs = new List<PrintJob>();
        foreach (ManagementObject row in entries)
        {
            using (row)
            {
                if (jobs.Count == 128) { partial = true; return jobs; }
                jobs.Add(ReadPrintJob(row));
            }
        }
        partial = false;
        return jobs;
    }

    private static object CancelPrint(JsonElement args, long expires)
    {
        var target = Target(args);
        using var query = Query("SELECT Name,JobId,Status,TimeSubmitted FROM Win32_PrintJob");
        using var entries = query.Get();
        var count = 0;
        foreach (ManagementObject row in entries)
        {
            using (row)
            {
                if (++count > 128) break;
                if (ReadPrintJob(row).Target != target) continue;
                // Refresh the provider object immediately before deleting it.
                row.Get();
                if (ReadPrintJob(row).Target != target) throw new NativeFailure("target_changed");
                EnsureJobCurrent(expires);
                row.Delete(new DeleteOptions { Timeout = WmiTimeout });
                if (!Confirm(() => !PrintJobs(out var partial).Any(job => job.Target == target) && !partial))
                    throw new NativeFailure("result_unconfirmed");
                return new { changed = true };
            }
        }
        throw new NativeFailure("target_changed");
    }

    [DllImport("wtsapi32.dll", EntryPoint = "WTSSendMessageW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSSendMessage(IntPtr server, int session, string title, int titleBytes,
        string message, int messageBytes, int style, int seconds, out int response, bool wait);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSDisconnectSession(IntPtr server, int session, bool wait);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSLogoffSession(IntPtr server, int session, bool wait);
}
