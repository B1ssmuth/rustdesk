using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.Reflection.PortableExecutable;
using System.ServiceProcess;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

sealed class NativeFailure(string code, int? windowsError = null) : Exception
{
    internal string Code { get; } = code;
    internal int? WindowsError { get; } = windowsError;
}

static partial class NativeOperations
{
    private static readonly Regex ServiceName = new(@"\A[^\\/\p{Cc}]{1,256}\z", RegexOptions.CultureInvariant);
    private static readonly Regex OperatorSid = new(@"\AS-1-[0-9]+(?:-[0-9]+){1,15}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Generation = new(@"\A[0-9]{20}\z", RegexOptions.CultureInvariant);
    private static readonly Regex YesDeskBinary = new(@"yes[\s_-]*(?:desk|itech)|rustdesk|hbbclient",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Executable = new("^(\"([a-z]:\\\\[^\"]+?\\.exe)\"|([a-z]:\\\\[^\\s\"]+?\\.exe))(?:\\s|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex SecurityService = new(
        @"defender|endpoint.?protection|antivirus|kaspersky|crowdstrike|sentinelone|sophos|symantec|eset|trendmicro|cylance|carbonblack|forti(?:client|edr|proxy|esnac|tray)|ciscoamp|trellix|mcafee|bitdefender|malwarebytes|tanium|zscaler|cortex.?xdr|crowdstrike.?falcon",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly HashSet<string> ProtectedServices = new(
        "WinRM sshd TermService RpcSs RpcEptMapper EventLog BFE MpsSvc SamSs LSM DcomLaunch PlugPlay Power Schedule WinDefend WdNisSvc SecurityHealthService wscsvc LanmanWorkstation LanmanServer Netlogon Dnscache Dhcp gpsvc CryptSvc Winmgmt avp klnagent Sense"
            .Split(' '), StringComparer.OrdinalIgnoreCase);
    private static readonly TimeSpan WmiTimeout = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan ServiceTimeout = TimeSpan.FromSeconds(8);

    internal static bool IsOperatorSid(string? value) =>
        value is { Length: <= 184 } && OperatorSid.IsMatch(value);

    private static JsonElement Arguments(JsonElement input, params string[] permitted)
    {
        if (input.ValueKind != JsonValueKind.Object) throw new InvalidDataException();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var member in input.EnumerateObject())
            if (!permitted.Contains(member.Name, StringComparer.Ordinal) || !seen.Add(member.Name))
                throw new InvalidDataException();
        return input;
    }

    private static string Text(JsonElement arg, string name, int maximum)
    {
        var value = arg.GetProperty(name).GetString();
        return value is not null && value.Length <= maximum ? value : throw new InvalidDataException();
    }

    private static long? Number(JsonElement arg, string name, long minimum, long maximum)
    {
        if (!arg.TryGetProperty(name, out var item)) return null;
        var value = item.GetInt64();
        return value >= minimum && value <= maximum ? value : throw new InvalidDataException();
    }

    internal static bool IsKnownOperation(string operation) => operation is
        "process_list" or "process_stop" or "process_restart" or "process_priority" or "service_list" or "service_start" or "service_stop" or
        "service_restart" or "service_pause" or "service_continue" or "service_mode" or "events_system" or "events_application" or
        "events_security" or "diagnostics" or "power_restart" or "power_shutdown" or
        "network_ping" or "network_dns" or "print_cancel" or "session_notify" or
        "session_disconnect" or "session_logoff" or "session_lock" or "software_candidates" or "software_remove" or "software_install" or "file_list" or "file_change" or "file_transfer";

    internal static Task<object> ExecuteOperatorAdministration(NativeJobs.Job job) =>
        RunAsOperator(job, "operator_identity", _ => Task.FromResult(job.Operation switch
        {
            "process_list" => Processes(Arguments(job.Arguments, "operator_context")),
            "process_stop" or "process_restart" => Stop(Arguments(job.Arguments, "pid", "started", "operator_context"),
                job.Operation == "process_restart"),
            "process_priority" => SetProcessPriority(Arguments(job.Arguments, "pid", "started", "priority", "operator_context")),
            "service_list" => Services(Arguments(job.Arguments, "operator_context")),
            "service_start" or "service_stop" or "service_restart" or "service_pause" or "service_continue" or "service_mode" =>
                ChangeService(job.Operation, Arguments(job.Arguments, "service", "mode", "operator_context")),
            _ => throw new InvalidDataException(),
        }));

    internal static object Execute(NativeJobs.Job job) => job.Operation switch
    {
        "process_list" => Processes(Arguments(job.Arguments)),
        "process_stop" or "process_restart" => Stop(Arguments(job.Arguments, "pid", "started"), job.Operation == "process_restart"),
        "service_list" => Services(Arguments(job.Arguments)),
        "service_start" or "service_stop" or "service_restart" or "service_pause" or "service_continue" =>
            ChangeService(job.Operation, Arguments(job.Arguments, "service")),
        "service_mode" => ChangeService(job.Operation, Arguments(job.Arguments, "service", "mode")),
        "diagnostics" => Diagnostics(Arguments(job.Arguments, "category")),
        "network_ping" or "network_dns" => NetworkProbe(job.Operation, Arguments(job.Arguments, "target", "scope")),
        "print_cancel" => CancelPrint(Arguments(job.Arguments, "target"), job.Expires),
        "session_notify" or "session_disconnect" or "session_logoff" or "session_lock" =>
            ChangeSession(job.Operation, Arguments(job.Arguments, "session", "target", "message"), job.Expires),
        "software_candidates" => RemovalCandidates(Arguments(job.Arguments, "explain", "file_reasons")),
        "events_system" => Events("System", EventArgs(job.Arguments)),
        "events_application" => Events("Application", EventArgs(job.Arguments)),
        "events_security" => Events("Security", EventArgs(job.Arguments)),
        "power_restart" => Power(true, Arguments(job.Arguments, "seconds")),
        "power_shutdown" => Power(false, Arguments(job.Arguments, "seconds")),
        _ => throw new InvalidDataException(),
    };

    private static ManagementObjectSearcher Query(string query, string scope = @"\\.\root\cimv2") =>
        new(new ManagementScope(scope), new ObjectQuery(query),
            new System.Management.EnumerationOptions { Timeout = WmiTimeout, ReturnImmediately = true, Rewindable = false });

    private static string? Bound(string? value, int limit) =>
        value?.Length > limit ? value[..limit] : value;

    private static string Stamp(DateTime value) =>
        value.ToUniversalTime().ToString("yyyyMMddHHmmssffffff", CultureInfo.InvariantCulture);

    private static bool ProtectedFile(string? path) =>
        string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) ||
        IsWindowsPath(path) || YesDeskBinary.IsMatch(path) || SecurityService.IsMatch(path);

    private static bool IsWindowsPath(string path)
    {
        var system = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows)));
        return Path.GetFullPath(path).StartsWith(system + Path.DirectorySeparatorChar,
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsSystemExecutable(string path, string name) =>
        path.Equals(Path.Combine(Environment.SystemDirectory, name), StringComparison.OrdinalIgnoreCase);

    private static readonly HashSet<string> CoreWindowsExecutables = new(
        "smss.exe csrss.exe wininit.exe services.exe lsass.exe lsaiso.exe winlogon.exe svchost.exe fontdrvhost.exe dwm.exe MsMpEng.exe NisSrv.exe SecurityHealthService.exe"
            .Split(' '), StringComparer.OrdinalIgnoreCase);

    private static bool ProtectedProcessFile(string path)
    {
        if (!Path.IsPathFullyQualified(path) || YesDeskBinary.IsMatch(path) || SecurityService.IsMatch(path))
            return true;
        return IsWindowsPath(path) && CoreWindowsExecutables.Contains(Path.GetFileName(path));
    }

    private static bool MissingProcessData(Exception error) =>
        error is ManagementException or COMException or UnauthorizedAccessException or
            InvalidOperationException or ArgumentException or FormatException or OverflowException or
            InvalidCastException or Win32Exception;

    internal static T? ProcessField<T>(Func<T?> read)
    {
        try { return read(); }
        catch (Exception error) when (MissingProcessData(error)) { return default; }
    }

    private static uint? ProcessNumber(ManagementObject row, string property) =>
        ProcessField<uint?>(() => row[property] is { } value ? Convert.ToUInt32(value) : null);

    private static string? Owner(ManagementObject entry) => ProcessField(() =>
    {
        using var owner = entry.InvokeMethod("GetOwner", null,
            new InvokeMethodOptions { Timeout = TimeSpan.FromSeconds(1) });
        if (owner?["ReturnValue"] is not { } status || Convert.ToUInt32(status) != 0 ||
            owner["User"] is not string user || string.IsNullOrWhiteSpace(user))
            return null;
        return owner["Domain"] is string domain && domain.Length > 0 ? domain + "\\" + user : user;
    });

    private static string[] RestartPaths()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(@"SOFTWARE\YES Apart\YES Desk\Enterprise");
        return key?.GetValue("RestartableApplications") as string[] ?? [];
    }

    private static bool Restartable(string? path, string[] approved)
    {
        if (path is not { Length: > 3 } || path[1] != ':' || !char.IsAsciiLetter(path[0]) ||
            ProtectedProcessFile(path) || !Path.GetExtension(path).Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(path) || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            return false;
        if (approved.Length != 0 && !approved.Contains(path, StringComparer.OrdinalIgnoreCase)) return false;
        try
        {
            using var stream = File.OpenRead(path);
            using var pe = new PEReader(stream);
            return pe.PEHeaders.PEHeader?.Subsystem == Subsystem.WindowsGui;
        }
        catch (Exception error) when (error is IOException or BadImageFormatException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static object Processes(JsonElement _)
    {
        var approvedRestarts = RestartPaths();
        var usage = new Dictionary<uint, double>();
        var timer = Stopwatch.StartNew();
        try
        {
            using var cpuQuery = Query("SELECT IDProcess,PercentProcessorTime FROM Win32_PerfFormattedData_PerfProc_Process");
            using var counters = cpuQuery.Get();
            foreach (ManagementObject item in counters)
            {
                using (item)
                {
                    if (timer.Elapsed > WmiTimeout) break;
                    var pid = ProcessNumber(item, "IDProcess");
                    var percent = ProcessField<double?>(() => item["PercentProcessorTime"] is { } value
                        ? Convert.ToDouble(value) : null);
                    if (pid is > 0 && percent is { } sample && double.IsFinite(sample))
                        usage[pid.Value] = Math.Clamp(sample / Environment.ProcessorCount, 0, 100);
                }
            }
        }
        catch (Exception error) when (MissingProcessData(error)) { }

        var rows = new List<object>();
        var seen = new HashSet<uint>();
        try
        {
            // The complete WMI object is needed for GetOwner on Windows providers
            // that omit method information from projected objects.
            using var query = Query("SELECT * FROM Win32_Process");
            using var entries = query.Get();
            foreach (ManagementObject entry in entries)
            {
                using (entry)
                {
                    if (rows.Count == 512 || timer.Elapsed > TimeSpan.FromSeconds(16))
                    {
                        break;
                    }
                    if (ProcessNumber(entry, "ProcessId") is not { } pid || !seen.Add(pid)) continue;
                    var file = ProcessField(() => entry["ExecutablePath"] as string);
                    var started = ProcessField(() => entry["CreationDate"] is string creation
                        ? Stamp(ManagementDateTimeConverter.ToDateTime(creation)) : null);
                    var session = ProcessNumber(entry, "SessionId");
                    var stopReason = pid <= 4 ? "protected" : "process_changed";
                    string? restartReason = "restart_unsupported";
                    if (pid > 4 && started is not null)
                    {
                        using var handle = OpenProcess(ProcessAccess, false, pid);
                        stopReason = ProcessDecision(handle, pid, started, out var actual, out var actualSession, out var path);
                        if (stopReason is null)
                        {
                            started = actual;
                            file = path;
                            session = actualSession;
                            if (ProcessField<bool?>(() => Restartable(path, approvedRestarts)) == true)
                            {
                                var command = ProcessField(() => entry["CommandLine"] as string);
                                restartReason = RestartArguments(command, path!) is not null && HasRestartContext(handle, actualSession)
                                    ? null : "restart_context";
                            }
                        }
                    }
                    var priorityReason = ReadPriority(pid, started, out var priorityStarted);
                    rows.Add(new
                    {
                        pid, name = Bound(ProcessField(() => entry["Name"] as string), 256),
                        path = Bound(file, 512),
                        user = Bound(timer.Elapsed < TimeSpan.FromSeconds(12) ? Owner(entry) : null, 256),
                        cpu = usage.TryGetValue(pid, out var value) ? Math.Round(value, 1) : (double?)null,
                        ram = ProcessField<ulong?>(() => entry["WorkingSetSize"] is { } memory
                            ? Convert.ToUInt64(memory) : null),
                        started_at = started,
                        session,
                        started = stopReason is null ? started : null,
                        priority_started = priorityReason is null ? priorityStarted : null,
                        priority_reason = priorityReason,
                        restartable = stopReason is null && restartReason is null,
                        stop_reason = stopReason,
                        restart_reason = stopReason ?? restartReason,
                    });
                }
            }
        }
        catch (Exception error) when (MissingProcessData(error)) { }

        // Supplement the rich WMI sample with the operating-system snapshot,
        // including PIDs for which WMI did not return metadata in time.
        var processes = Process.GetProcesses();
        try
        {
            foreach (var process in processes)
            {
                var pid = (uint)process.Id;
                if (!seen.Add(pid)) continue;
                using var handle = pid > 4 ? OpenProcess(ProcessAccess, false, pid) : null;
                string? started = null, path = null;
                uint actualSession = 0;
                var reason = handle is null ? "protected" :
                    ProcessDecision(handle, pid, null, out started, out actualSession, out path);
                var priorityReason = ReadPriority(pid, started, out var priorityStarted);
                rows.Add(new
                {
                    pid, name = Bound(ProcessField(() => process.ProcessName), 256), path = Bound(path, 512),
                    user = (string?)null, cpu = (double?)null, ram = ProcessField<long?>(() => process.WorkingSet64),
                    started_at = started, started = reason is null ? started : null,
                    session = actualSession == 0 ? ProcessField<int?>(() => process.SessionId) : (int?)actualSession,
                    stop_reason = reason, restart_reason = reason ?? "restart_context",
                    priority_started = priorityReason is null ? priorityStarted : null, priority_reason = priorityReason,
                });
            }
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }
        return new { rows, truncated = false };
    }

    private const uint ProcessAccess = 0x00100000 | 0x1000 | 0x0001; // synchronize, query, terminate

    private static string? ProcessDecision(SafeProcessHandle handle, uint pid, string? expected,
        out string? started, out uint session, out string? path)
    {
        started = path = null;
        session = 0;
        if (handle.IsInvalid)
            return Marshal.GetLastWin32Error() == 87 ? "process_changed" : "windows_permission";
        if (!GetProcessTimes(handle, out var creation, out _, out _, out _) ||
            WaitForSingleObject(handle, 0) != 258)
            return "process_changed";
        started = Stamp(DateTime.FromFileTimeUtc(creation));
        if (expected is not null && started != expected) return "process_changed";
        if (!ProcessIdToSessionId(pid, out session) ||
            !IsProcessCritical(handle, out var critical) || critical ||
            !GetProcessInformation(handle, 7, out var protection, sizeof(uint)) || protection != 0xffff_fffe)
            return "protected";
        var buffer = new char[32768];
        var size = buffer.Length;
        if (!QueryFullProcessImageName(handle, 0, buffer, ref size))
            return "windows_permission";
        path = new string(buffer, 0, size);
        return ProtectedProcessFile(path) ? "protected" : null;
    }

    internal static bool BareCommand(string? command, string path)
    {
        if (string.IsNullOrWhiteSpace(command)) return false;
        var executable = command.Trim();
        if (executable.Length > 1 && executable[0] == '"' && executable[^1] == '"')
            executable = executable[1..^1];
        else if (executable.Any(char.IsWhiteSpace)) return false;
        return executable.Equals(path, StringComparison.OrdinalIgnoreCase) ||
            executable.Equals(Path.GetFileName(path), StringComparison.OrdinalIgnoreCase);
    }

    private static string[]? RestartArguments(string? command, string path)
    {
        if (BareCommand(command, path)) return [];
        if (command is not { Length: > 0 and <= 4096 } || command.Any(char.IsControl)) return null;
        var vector = CommandLineToArgv(command, out var length);
        if (vector == IntPtr.Zero) return null;
        try
        {
            if (length is < 2 or > 32) return null;
            var image = Marshal.PtrToStringUni(Marshal.ReadIntPtr(vector));
            if (!string.Equals(path, image, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(Path.GetFileName(path), image, StringComparison.OrdinalIgnoreCase)) return null;
            var args = new string[length - 1];
            for (var index = 1; index < length; index++)
            {
                var value = Marshal.PtrToStringUni(Marshal.ReadIntPtr(vector, index * IntPtr.Size));
                if (value is null || value.Any(char.IsControl)) return null;
                args[index - 1] = value;
            }
            return args;
        }
        finally { LocalFree(vector); }
    }

    private static object Stop(JsonElement args, bool restart)
    {
        var pid = (uint)(Number(args, "pid", 5, int.MaxValue) ?? throw new InvalidDataException());
        var expected = Text(args, "started", 20);
        if (!Generation.IsMatch(expected)) throw new InvalidDataException();
        using var handle = OpenProcess(ProcessAccess, false, pid);
        var reason = ProcessDecision(handle, pid, expected, out _, out var session, out var path);
        if (reason is not null) throw new NativeFailure(reason);
        if (restart)
        {
            if (!Restartable(path, RestartPaths())) throw new NativeFailure("restart_unsupported");
            using var query = Query($"SELECT CommandLine FROM Win32_Process WHERE ProcessId={pid}");
            using var rows = query.Get();
            using var row = rows.Cast<ManagementObject>().SingleOrDefault();
            var launchArguments = RestartArguments(row?["CommandLine"] as string, path!)
                ?? throw new NativeFailure("restart_context");
            return Restart(handle, session, path!, launchArguments);
        }
        Terminate(handle);
        return new { stopped = true };
    }

    private static object SetProcessPriority(JsonElement args)
    {
        var pid = (uint)(Number(args, "pid", 5, int.MaxValue) ?? throw new InvalidDataException());
        var started = Text(args, "started", 20);
        if (!Generation.IsMatch(started)) throw new InvalidDataException();
        var priority = Text(args, "priority", 16) switch
        {
            "idle" => 0x40u, "below_normal" => 0x4000u, "normal" => 0x20u,
            "above_normal" => 0x8000u, "high" => 0x80u,
            _ => throw new InvalidDataException(),
        };
        using var handle = OpenProcess(PriorityAccess, false, pid);
        var reason = ProcessDecision(handle, pid, started, out _, out _, out _);
        if (reason is not null) throw new NativeFailure(reason);
        if (!SetPriorityClass(handle, priority)) throw new Win32Exception(Marshal.GetLastWin32Error());
        return new { changed = true };
    }

    private const uint PriorityAccess = 0x00100000 | 0x1000 | 0x0200;

    private static string? ReadPriority(uint pid, string? expected, out string? started)
    {
        started = null;
        if (pid <= 4) return "protected";
        using var handle = OpenProcess(PriorityAccess, false, pid);
        return ProcessDecision(handle, pid, expected, out started, out _, out _);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetPriorityClass(SafeProcessHandle process, uint priority);

    private static void Terminate(SafeProcessHandle handle)
    {
        if (!TerminateProcess(handle, 1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (WaitForSingleObject(handle, 3000) != 0) throw new NativeFailure("timeout");
    }

    private static bool PlainUserToken(SafeAccessTokenHandle token) =>
        !IsTokenRestricted(token) &&
        GetTokenInformation(token, 20, out var elevated, sizeof(int), out _) && elevated == 0 &&
        GetTokenInformation(token, 29, out var appContainer, sizeof(int), out _) && appContainer == 0 &&
        GetTokenInformation(token, 12, out var session, sizeof(int), out _) && session > 0;

    private static bool HasRestartContext(SafeProcessHandle process, uint session)
    {
        if (!OpenProcessToken(process, 0xA, out var token)) return false;
        using (token) return ProcessField<bool?>(() => MatchesInteractiveUser(token, session)) == true;
    }

    private static bool MatchesInteractiveUser(SafeAccessTokenHandle token, uint session, string? employeeSid = null)
    {
        if (!PlainUserToken(token) ||
            !GetTokenInformation(token, 12, out var actualSession, sizeof(int), out _) || actualSession != session)
            return false;
        using var original = new WindowsIdentity(token.DangerousGetHandle());
        using var op = WindowsIdentity.GetCurrent(ifImpersonating: true);
        var expectedSid = employeeSid ?? op?.User?.Value;
        return expectedSid is not null && expectedSid == original.User?.Value &&
            original.Groups?.OfType<SecurityIdentifier>().Any(group =>
                group.IsWellKnown(WellKnownSidType.InteractiveSid) ||
                group.IsWellKnown(WellKnownSidType.RemoteLogonIdSid)) == true;
    }

    internal static object ExecuteManagedRestart(JsonElement arguments, long expires)
    {
        using var executor = WindowsIdentity.GetCurrent();
        if (!executor.IsSystem) throw new NativeFailure("maintenance_authorization");
        var args = Arguments(arguments, "pid", "started", "session", "image", "sha256", "args_sha256");
        var pid = (uint)(Number(args, "pid", 5, int.MaxValue) ?? throw new InvalidDataException());
        var sessionId = (int)(Number(args, "session", 1, int.MaxValue) ?? throw new InvalidDataException());
        var expected = Text(args, "started", 20);
        var image = Text(args, "image", 512);
        var digest = Text(args, "sha256", 64);
        if (!Generation.IsMatch(expected) || digest.Length != 64 || !digest.All(char.IsAsciiHexDigit))
            throw new InvalidDataException();

        using var handle = OpenProcess(ProcessAccess, false, pid);
        var reason = ProcessDecision(handle, pid, expected, out _, out var session, out var path);
        if (reason is not null) throw new NativeFailure(reason);
        if (session != sessionId || !string.Equals(path, image, StringComparison.OrdinalIgnoreCase) ||
            !AllowedUninstallerPath(path!) || !Restartable(path, RestartPaths()))
            throw new NativeFailure("restart_unsupported");
        var employee = ReadSession(sessionId);
        if (employee is not { State: "active" } || !employee.Sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)) throw new NativeFailure("restart_context");
        if (!OpenProcessToken(handle, 0xA, out var original)) throw new NativeFailure("restart_context");
        using (original)
        {
            if (!MatchesInteractiveUser(original, session, employee.Sid))
                throw new NativeFailure("restart_context");
        }
        using var executable = OpenInstallerForOperator(path!, 0x21, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
        if (executable.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        using (var stream = FileContent(executable, FileAccess.Read))
        {
            if (stream.Length > 256L * 1024 * 1024 ||
                !CryptographicOperations.FixedTimeEquals(SHA256.HashData(stream), Convert.FromHexString(digest)))
                throw new NativeFailure("installer_integrity");
        }
        using var query = Query($"SELECT CommandLine FROM Win32_Process WHERE ProcessId={pid}");
        using var rows = query.Get();
        using var row = rows.Cast<ManagementObject>().SingleOrDefault();
        var launch = RestartArguments(row?["CommandLine"] as string, path!);
        if (launch is null || !MatchesRestartArguments(launch, args.TryGetProperty("args_sha256", out var fingerprint)
                ? fingerprint.GetString() : null))
            throw new NativeFailure("restart_arguments");

        const string title = "YES Desk";
        var message = $"ИТ-служба запрашивает перезапуск {Path.GetFileName(path)}. Сохраните изменения. Разрешить перезапуск?";
        EnsureJobCurrent(expires);
        if (!WTSSendMessage(IntPtr.Zero, sessionId, title, title.Length * 2, message, message.Length * 2,
                0x124, 15, out var response, true))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (response != 6) throw new NativeFailure("restart_declined");
        var current = ReadSession(sessionId);
        if (current is not { State: "active" } || current.LogonAt != employee.LogonAt || current.Sid != employee.Sid)
            throw new NativeFailure("restart_context");
        return Restart(handle, session, path!, launch, employee.Sid);
    }

    internal static bool MatchesRestartArguments(string[] arguments, string? approvedDigest)
    {
        if (approvedDigest is null) return arguments.Length == 0;
        if (approvedDigest.Length != 64 || !approvedDigest.All(char.IsAsciiHexDigit)) return false;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        Span<byte> size = stackalloc byte[sizeof(int)];
        foreach (var argument in arguments)
        {
            var bytes = Encoding.UTF8.GetBytes(argument);
            BinaryPrimitives.WriteInt32LittleEndian(size, bytes.Length);
            sha.AppendData(size);
            sha.AppendData(bytes);
        }
        return CryptographicOperations.FixedTimeEquals(sha.GetHashAndReset(), Convert.FromHexString(approvedDigest));
    }

    private static object Restart(SafeProcessHandle process, uint session, string path, string[] arguments,
        string? employeeSid = null)
    {
        if (!OpenProcessToken(process, 0xA, out var token))
            throw new NativeFailure("restart_context");
        using (token)
        {
            if (!MatchesInteractiveUser(token, session, employeeSid)) throw new NativeFailure("restart_context");
            using var executable = OpenInstallerForOperator(path, 0x21, 1, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero);
            if (executable.IsInvalid) throw new NativeFailure("windows_permission");
            if (!DuplicateTokenEx(token, 0xB, IntPtr.Zero, 2, 1, out var primary))
                throw new NativeFailure("restart_context");
            using (primary)
            {
                // Create the replacement under the verified same operator's
                // interactive token before terminating the original process.
                var launched = WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle, () =>
                {
                    if (!CreateEnvironmentBlock(out var environment, primary, false))
                        throw new NativeFailure("restart_context");
                    try
                    {
                        var startup = new StartupInfo
                        {
                            Size = Marshal.SizeOf<StartupInfo>(),
                            Desktop = @"winsta0\default",
                        };
                        var command = new StringBuilder(string.Join(' ', new[] { path }.Concat(arguments).Select(QuoteInstallerArgument)));
                        if (!CreateProcessAsUser(primary, path, command,
                            IntPtr.Zero, IntPtr.Zero, false, 0x404, environment,
                            Path.GetDirectoryName(path), ref startup, out var child))
                            throw new NativeFailure("restart_launch_failed");
                        return child;
                    }
                    finally { DestroyEnvironmentBlock(environment); }
                });
                using var handle = new SafeProcessHandle(launched.Process, ownsHandle: true);
                try
                {
                    if (WaitForSingleObject(process, 0) != 258)
                        throw new NativeFailure("process_changed");
                    Terminate(process);
                    if (ResumeRestartedProcessThread(launched.Thread) == uint.MaxValue ||
                        WaitForSingleObject(handle, 250) != 258)
                        throw new NativeFailure("restart_launch_failed");
                    if (employeeSid is not null)
                        return new { restarted = true, pid = launched.Pid, executor_sid = "S-1-5-18",
                            executor_context = "maintenance", run_as_sid = employeeSid };
                    return new { restarted = true, pid = launched.Pid };
                }
                catch
                {
                    // The newly created child belongs to the validated user.
                    _ = TerminateProcess(handle, 1);
                    throw;
                }
                finally { CloseHandle(launched.Thread); }
            }
        }
    }

    [DllImport("kernel32.dll", EntryPoint = "ResumeThread", ExactSpelling = true, SetLastError = true)]
    private static extern uint ResumeRestartedProcessThread(IntPtr thread);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        internal int Size;
        internal string? Reserved, Desktop, Title;
        internal int X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
        internal short ShowWindow, ReservedBytes;
        internal IntPtr Reserved2, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        internal IntPtr Process, Thread;
        internal uint Pid, ThreadId;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle source, uint access,
        IntPtr attributes, int impersonationLevel, int tokenType, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind,
        out int value, int size, out int returned);

    [DllImport("advapi32.dll")]
    private static extern bool IsTokenRestricted(SafeAccessTokenHandle token);


    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, SafeAccessTokenHandle token, bool inherit);

    [DllImport("userenv.dll")]
    private static extern bool DestroyEnvironmentBlock(IntPtr environment);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateProcessAsUser(SafeAccessTokenHandle token, string app, StringBuilder command,
        IntPtr processAttributes, IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment,
        string? directory, ref StartupInfo startup, out ProcessInformation result);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    private static string? ReadServiceMode(RegistryKey key) => key.GetValue("Start") switch
    {
        2 => key.GetValue("DelayedAutostart") is 1 ? "DelayedAuto" : "Auto",
        3 => "Manual",
        4 => "Disabled",
        _ => null,
    };

    private static object Services(JsonElement _)
    {
        var rows = new List<object>();
        using var configuration = ProcessField(() => Registry.LocalMachine.OpenSubKey(ServiceRegistryRoot));
        var services = ServiceController.GetServices();
        var metadata = new Dictionary<string, (string? Description, uint? Pid)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var query = Query("SELECT Name, Description, ProcessId FROM Win32_Service");
            using var entries = query.Get();
            foreach (ManagementObject item in entries)
            {
                using (item)
                {
                    if (item["Name"] is string service)
                        metadata[service] = (ProcessField(() => item["Description"] as string), ProcessNumber(item, "ProcessId"));
                }
            }
        }
        catch (Exception error) when (MissingProcessData(error)) { }
        try
        {
            foreach (var controller in services)
            {
                var name = controller.ServiceName;
                var details = metadata.GetValueOrDefault(name);
                var actions = new Dictionary<string, string?>();
                string[] operations = ["start", "stop", "restart", "pause", "continue", "mode"];
                using var key = ProcessField(() => configuration?.OpenSubKey(name));
                var path = ProcessField(() => key?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string);
                var mode = ProcessField(() => key is null ? null : ReadServiceMode(key));
                var protectedService = key is not null && ServiceName.IsMatch(name)
                    ? ProcessField<bool?>(() => IsProtectedService(name, path, controller)) : null;
                foreach (var operation in operations)
                    actions[operation] = protectedService switch
                    {
                        false => ServiceDecision(controller, name, operation, mode),
                        true => "protected",
                        null => "windows_permission",
                    };
                rows.Add(new
                {
                    name, manageable = actions.ContainsValue(null), actions,
                    display = Bound(ProcessField(() => controller.DisplayName), 256),
                    description = Bound(details.Description ?? ProcessField(() => key?.GetValue("Description") as string), 512),
                    pid = details.Pid,
                    status = ProcessField(() => controller.Status.ToString()), mode,
                    account = Bound(ProcessField(() => key?.GetValue("ObjectName") as string), 192),
                    path = Bound(path, 512),
                    dependencies = ProcessField(() => ServiceDependencies(controller)),
                });
            }
        }
        finally { foreach (var controller in services) controller.Dispose(); }
        return new { rows, truncated = false };
    }

    internal const string ServiceRegistryRoot = @"SYSTEM\CurrentControlSet\Services";

    internal static string ServiceRegistryPath(string name) => ServiceRegistryRoot + @"\" + name;

    private static bool IsProtectedService(string name, string? image, ServiceController controller)
    {
        if (ProtectedServices.Contains(name) || YesDeskBinary.IsMatch(name) || SecurityService.IsMatch(name) ||
            (controller.ServiceType & (ServiceType.Win32OwnProcess | ServiceType.Win32ShareProcess)) == 0)
            return true;
        using var key = Registry.LocalMachine.OpenSubKey(ServiceRegistryPath(name));
        if (key is null || key.GetValue("LaunchProtected") is int launchProtected && launchProtected != 0)
            return true;
        var executable = Executable.Match(Environment.ExpandEnvironmentVariables(image ?? ""));
        if (!executable.Success) return true;
        var path = executable.Groups[2].Value + executable.Groups[3].Value;
        if (YesDeskBinary.IsMatch(path) || SecurityService.IsMatch(path)) return true;
        using var parameters = key.OpenSubKey("Parameters");
        if (parameters?.GetValue("ServiceDll") is string module &&
            (YesDeskBinary.IsMatch(module) || SecurityService.IsMatch(module))) return true;
        return IsWindowsPath(path) && !IsSystemExecutable(path, "svchost.exe") &&
            CoreWindowsExecutables.Contains(Path.GetFileName(path));
    }

    private static string[] ServiceDependencies(ServiceController controller)
    {
        var dependencies = controller.ServicesDependedOn;
        try { return dependencies.Take(32).Select(item => item.ServiceName).ToArray(); }
        finally { foreach (var dependency in dependencies) dependency.Dispose(); }
    }

    private static bool HasRunningDependents(ServiceController controller)
    {
        var dependents = controller.DependentServices;
        try { return dependents.Any(item => item.Status != ServiceControllerStatus.Stopped); }
        finally { foreach (var dependent in dependents) dependent.Dispose(); }
    }

    private static string? ServiceDecision(ServiceController controller, string name, string action, string? mode, bool executing = false)
    {
        try
        {
            var state = controller.Status;
            var canStop = state is ServiceControllerStatus.Running or ServiceControllerStatus.Paused;
            uint access = action switch
            {
                "start" when state == ServiceControllerStatus.Stopped && mode is not (null or "Disabled") => 0x10,
                "stop" when canStop && controller.CanStop => 0x20,
                "restart" when canStop && controller.CanStop && mode is not (null or "Disabled") => 0x30,
                "pause" when state == ServiceControllerStatus.Running && controller.CanPauseAndContinue => 0x40,
                "continue" when state == ServiceControllerStatus.Paused && controller.CanPauseAndContinue => 0x40,
                "mode" => 0x02,
                _ => 0,
            };
            if (action is "start" or "restart" && mode == "Disabled")
            {
                if (executing) throw new NativeFailure("service_disabled", 1058);
                return "service_disabled";
            }
            if (access == 0) return "service_state";
            if ((action is "stop" or "restart") && HasRunningDependents(controller))
                return "service_dependents";
            using var manager = OpenSCManager(null, null, 1);
            if (manager.IsInvalid)
            {
                if (executing) throw new Win32Exception(Marshal.GetLastWin32Error());
                return "windows_permission";
            }
            using var handle = OpenService(manager, name, access);
            if (!handle.IsInvalid) return null;
            if (executing) throw new Win32Exception(Marshal.GetLastWin32Error());
            return "windows_permission";
        }
        catch (Exception error) when (!executing && MissingProcessData(error)) { return "windows_permission"; }
    }

    private sealed class ScmHandle() : SafeHandleZeroOrMinusOneIsInvalid(true)
    {
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScmHandle OpenSCManager(string? computer, string? database, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScmHandle OpenService(ScmHandle manager, string name, uint access);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    internal static object ExecuteMaintenanceService(string operation, JsonElement arguments)
    {
        if (operation is not ("service_start" or "service_stop" or "service_restart" or "service_mode"))
            throw new InvalidDataException();
        var args = Arguments(arguments, "service", "mode");
        if (args.TryGetProperty("mode", out _) != (operation == "service_mode"))
            throw new InvalidDataException();
        using var executor = WindowsIdentity.GetCurrent();
        if (!executor.IsSystem) throw new NativeFailure("maintenance_authorization");
        var name = Text(args, "service", 256);
        if (!ServiceName.IsMatch(name)) throw new InvalidDataException();
        using var configuration = Registry.LocalMachine.OpenSubKey(ServiceRegistryPath(name))
            ?? throw new NativeFailure("not_found", 1060);
        using var parameters = configuration.OpenSubKey("Parameters");
        if (!TrustedRegistryEntry(configuration) || parameters is not null && !TrustedRegistryEntry(parameters))
            throw new NativeFailure("maintenance_authorization");
        return new { changed = true, service_result = ChangeService(operation, args),
            executor_sid = executor.User!.Value, executor_context = "maintenance" };
    }

    private static object ChangeService(string operation, JsonElement args)
    {
        var name = Text(args, "service", 256);
        if (!ServiceName.IsMatch(name)) throw new InvalidDataException();
        using var key = Registry.LocalMachine.OpenSubKey(ServiceRegistryPath(name))
            ?? throw new NativeFailure("not_found", 1060);
        using var controller = new ServiceController { ServiceName = name };
        var path = key.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
        if (IsProtectedService(name, path, controller)) throw new NativeFailure("protected");
        var reason = ServiceDecision(controller, name, operation["service_".Length..], ReadServiceMode(key), executing: true);
        if (reason is not null) throw new NativeFailure(reason);
        if (operation == "service_pause")
        {
            controller.Pause();
            controller.WaitForStatus(ServiceControllerStatus.Paused, ServiceTimeout);
        }
        if (operation == "service_continue")
        {
            controller.Continue();
            controller.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
        }
        if (operation is "service_stop" or "service_restart")
        {
            if (controller.Status != ServiceControllerStatus.Stopped)
            {
                controller.Stop(stopDependentServices: false);
                controller.WaitForStatus(ServiceControllerStatus.Stopped, ServiceTimeout);
            }
        }
        if (operation is "service_start" or "service_restart")
        {
            if (controller.Status != ServiceControllerStatus.Running)
            {
                controller.Start();
                controller.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
            }
        }
        if (operation == "service_mode")
        {
            var mode = Text(args, "mode", 10);
            if (mode is not ("Automatic" or "DelayedAuto" or "Manual" or "Disabled")) throw new InvalidDataException();
            using var manager = OpenSCManager(null, null, 1);
            if (manager.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            using var handle = OpenService(manager, name, 2);
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            var startup = mode switch { "Automatic" or "DelayedAuto" => 2u, "Manual" => 3u, _ => 4u };
            if (!ChangeServiceConfig(handle, uint.MaxValue, startup, uint.MaxValue,
                null, null, IntPtr.Zero, null, null, null, null))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (startup == 2)
            {
                var delayed = mode == "DelayedAuto" ? 1 : 0;
                if (!ChangeServiceConfig2(handle, 3, ref delayed))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            if (ReadServiceMode(key) != (mode == "Automatic" ? "Auto" : mode))
                throw new NativeFailure("operation_failed");
        }
        controller.Refresh();
        return new { changed = true, status = controller.Status.ToString(), mode = ReadServiceMode(key) };
    }

    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfigW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ChangeServiceConfig(SafeHandle service, uint serviceType, uint startType,
        uint errorControl, string? binary, string? group, IntPtr tag, string? dependencies,
        string? account, string? password, string? displayName);

    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    private static extern bool ChangeServiceConfig2(SafeHandle service, uint level, ref int enabled);

    private static object Diagnostics(JsonElement args)
    {
        var category = Text(args, "category", 12);
        if (category == "sessions")
        {
            var sessions = Wts.Snapshot() ?? throw new NativeFailure("operation_failed");
            return new
            {
                rows = sessions.Select(session => new
                {
                    source = "windows_session",
                    target = SessionTarget(session),
                    actions = session.State switch
                    {
                        "active" when session.Transport == "rdp" => new[] { "session_notify", "session_disconnect", "session_logoff" },
                        "locked" when session.Transport == "rdp" => new[] { "session_disconnect", "session_logoff" },
                        "active" => new[] { "session_notify", "session_logoff" },
                        _ => new[] { "session_logoff" },
                    },
                    values = new
                    {
                        session.SessionId, session.Username, session.Transport, session.State,
                        session.LogonAt, session.LastInputAt,
                    },
                }).ToArray(),
            };
        }
        // Only fixed, read-only providers and fields are exposed over this operation.
        (string Class, string Fields, string? Filter)[] sources = category switch
        {
            "hardware" => [
                ("Win32_ComputerSystem", "Manufacturer,Model,TotalPhysicalMemory,Domain,PartOfDomain", null),
                ("Win32_BIOS", "Manufacturer,SMBIOSBIOSVersion,SerialNumber", null),
                ("Win32_BaseBoard", "Manufacturer,Product,SerialNumber", null),
                ("Win32_Processor", "Name,MaxClockSpeed,CurrentClockSpeed,NumberOfCores,NumberOfLogicalProcessors", null),
                ("Win32_PhysicalMemory", "DeviceLocator,Manufacturer,Capacity,Speed", null),
                ("Win32_VideoController", "Name,DriverVersion", null),
                ("Win32_OperatingSystem", "Caption,Version,BuildNumber,LastBootUpTime", null),
                ("Win32_Tpm", "SpecVersion,IsEnabled_InitialValue,IsActivated_InitialValue", null),
                ("Win32_EncryptableVolume", "DriveLetter,ProtectionStatus", null),
                ("SoftwareLicensingProduct", "Name,LicenseStatus", "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL"),
            ],
            "network" => [
                ("Win32_NetworkAdapter", "Name,MACAddress,NetConnectionStatus,Speed", "PhysicalAdapter=TRUE"),
                ("Win32_NetworkAdapterConfiguration", "Description,MACAddress,IPAddress,IPSubnet,DefaultIPGateway,DNSServerSearchOrder,DHCPEnabled", "IPEnabled=TRUE"),
                ("MSFT_NetRoute", "DestinationPrefix,NextHop,InterfaceIndex,RouteMetric,AddressFamily", null),
                ("MSFT_NetTCPConnection", "LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess", null),
            ],
            "disks" => [
                ("Win32_DiskDrive", "Model,Manufacturer,SerialNumber,MediaType,InterfaceType,Size,Status", null),
                ("Win32_LogicalDisk", "DeviceID,VolumeName,FileSystem,Size,FreeSpace", "DriveType=3"),
                ("MSFT_PhysicalDisk", "FriendlyName,Manufacturer,Model,SerialNumber,MediaType,BusType,HealthStatus,Size", null),
                ("MSStorageDriver_FailurePredictStatus", "InstanceName,PredictFailure,Reason", null),
            ],
            "updates" => [("Win32_QuickFixEngineering", "HotFixID,Description,InstalledOn", null)],
            "printers" => [
                ("Win32_Printer", "Name,DriverName,PortName,PrinterStatus,WorkOffline", null),
            ],
            _ => throw new InvalidDataException(),
        };
        var rows = new List<object>();
        var printerRows = new List<Dictionary<string, string?>>();
        var timer = Stopwatch.StartNew();
        var unavailable = new List<string>();
        var truncated = false;
        foreach (var source in sources)
        {
            if (timer.Elapsed > TimeSpan.FromSeconds(18))
            {
                truncated = true;
                break;
            }
            var fields = source.Fields.Split(',');
            var where = source.Filter is null ? "" : " WHERE " + source.Filter;
            try
            {
                var scope = source.Class switch
                {
                    "Win32_Tpm" => @"\\.\root\cimv2\Security\MicrosoftTpm",
                    "Win32_EncryptableVolume" => @"\\.\root\cimv2\Security\MicrosoftVolumeEncryption",
                    "MSFT_NetTCPConnection" or "MSFT_NetRoute" => @"\\.\root\StandardCimv2",
                    "MSFT_PhysicalDisk" => @"\\.\root\Microsoft\Windows\Storage",
                    "MSStorageDriver_FailurePredictStatus" => @"\\.\root\wmi",
                    _ => @"\\.\root\cimv2",
                };
                using var query = Query($"SELECT {source.Fields} FROM {source.Class}{where}", scope);
                using var entries = query.Get();
                var count = 0;
                foreach (ManagementObject entry in entries)
                {
                    using (entry)
                    {
                        if (++count > 128 || timer.Elapsed > TimeSpan.FromSeconds(18))
                        {
                            truncated = true;
                            break;
                        }
                        var values = new Dictionary<string, string?>();
                        foreach (var field in fields)
                            values[field] = ProcessField(() => Bound(entry[field] switch
                            {
                                string[] strings => string.Join(", ", strings),
                                null => null,
                                var value => Convert.ToString(value, CultureInfo.InvariantCulture),
                            }, 256));
                        if (source.Class == "MSFT_NetTCPConnection" &&
                            int.TryParse(values["OwningProcess"], out var ownerPid))
                        {
                            values["ProcessName"] = ProcessField(() =>
                            {
                                using var process = Process.GetProcessById(ownerPid);
                                return Bound(process.ProcessName, 256);
                            });
                        }
                        if (source.Class == "Win32_OperatingSystem" && values["LastBootUpTime"] is { } timestamp)
                        {
                            values["LastBootUpTime"] = ProcessField(() =>
                                Stamp(ManagementDateTimeConverter.ToDateTime(timestamp)));
                            if (DateTimeOffset.TryParse(values["LastBootUpTime"], out var boot))
                                values["UptimeSeconds"] = Math.Max(0, (long)(DateTimeOffset.UtcNow - boot).TotalSeconds)
                                    .ToString(CultureInfo.InvariantCulture);
                        }
                        if (source.Class == "MSFT_PhysicalDisk")
                            ReadDiskReliability(entry, values);
                        if (source.Class == "Win32_Printer") printerRows.Add(values);
                        rows.Add(new { source = source.Class, values });
                    }
                }
            }
            catch (Exception error) when (MissingProcessData(error)) { unavailable.Add(source.Class); }
        }
        if (category == "printers")
        {
            try
            {
                var jobs = PrintJobs(out var partial);
                truncated |= partial;
                if (!partial)
                {
                    var counts = jobs.GroupBy(job => job.Printer, StringComparer.OrdinalIgnoreCase)
                        .ToDictionary(group => group.Key, group => group.Count(), StringComparer.OrdinalIgnoreCase);
                    foreach (var printer in printerRows)
                        if (printer.TryGetValue("Name", out var name) && name is not null)
                            printer["QueueCount"] = counts.GetValueOrDefault(name).ToString(CultureInfo.InvariantCulture);
                }
                var defaultPrinter = ProcessField(ReadDefaultPrinter);
                foreach (var printer in printerRows)
                    if (defaultPrinter is not null && printer.TryGetValue("Name", out var name) &&
                        string.Equals(name, defaultPrinter, StringComparison.OrdinalIgnoreCase))
                        printer["DefaultForActiveUser"] = "true";
                rows.AddRange(jobs.Select(job => new
                {
                    source = "Win32_PrintJob",
                    job.Target,
                    values = new { name = job.Printer, job.JobId, job.Status, job.Submitted },
                }));
            }
            catch (Exception error) when (MissingProcessData(error)) { unavailable.Add("Win32_PrintJob"); }
        }
        if (category is "updates" or "hardware")
        {
            try
            {
                using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                if (category == "hardware")
                {
                    using var state = machine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
                    rows.Add(new { source = "secure_boot", values = new { Enabled = state?.GetValue("UEFISecureBootEnabled") } });
                }
                else
                {
                    using var servicing = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
                    using var update = machine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
                    using var controller = new ServiceController("wuauserv");
                    rows.Add(new
                    {
                        source = "update_status",
                        values = new
                        {
                            RebootPending = servicing is not null || update is not null,
                            ServiceStatus = controller.Status.ToString(),
                        },
                    });
                }
            }
            catch (Exception error) when (MissingProcessData(error)) { unavailable.Add(category); }
        }
        if (category == "updates")
        {
            try
            {
                var query = new EventLogQuery("Microsoft-Windows-WindowsUpdateClient/Operational",
                    PathType.LogName, "*[System[(EventID=19 or EventID=20)]]") { ReverseDirection = true };
                using var reader = new EventLogReader(query);
                var errors = 0;
                var success = false;
                for (var i = 0; i < 32 && (!success || errors < 5); i++)
                {
                    using var entry = reader.ReadEvent(TimeSpan.FromMilliseconds(500));
                    if (entry is null) break;
                    if (entry.Id == 19 && !success)
                    {
                        success = true;
                        rows.Add(new { source = "update_success", values = new { entry.TimeCreated } });
                    }
                    if (entry.Id == 20 && errors++ < 5)
                        rows.Add(new { source = "update_error", values = new { entry.TimeCreated, entry.Id } });
                }
            }
            catch (Exception error) when (error is EventLogException or UnauthorizedAccessException or System.TimeoutException)
            {
                unavailable.Add("WindowsUpdateClient");
            }
        }
        return new { rows, unavailable, truncated };
    }

    private static JsonElement EventArgs(JsonElement args) =>
        Arguments(args, "source", "eventId", "level", "since", "until", "before", "record");

    private static void ReadDiskReliability(ManagementObject disk, Dictionary<string, string?> values)
    {
        string[] fields = ["Temperature", "PowerOnHours", "Wear", "ReadErrorsTotal", "WriteErrorsTotal",
            "ReadErrorsUncorrected", "WriteErrorsUncorrected"];
        foreach (var field in fields) values[field] = null;
        try
        {
            using var output = disk.InvokeMethod("GetStorageReliabilityCounter", null, new InvokeMethodOptions
            {
                Timeout = TimeSpan.FromSeconds(2),
            });
            if (output is null || Convert.ToUInt32(output["ReturnValue"], CultureInfo.InvariantCulture) != 0)
                return;
            using var counters = output["StorageReliabilityCounter"] switch
            {
                ManagementBaseObject embedded => embedded,
                string path when path.Length > 0 => new ManagementObject(disk.Scope, new ManagementPath(path),
                    new ObjectGetOptions { Timeout = TimeSpan.FromSeconds(2) }),
                _ => null,
            };
            if (counters is null) return;
            foreach (var field in fields)
                values[field] = ProcessField(() => counters[field] is { } value ? Convert.ToString(value, CultureInfo.InvariantCulture) : null);
            if (int.TryParse(values["Wear"], out var wear) && wear is >= 0 and <= 100)
                values["RemainingEndurance"] = (100 - wear).ToString(CultureInfo.InvariantCulture);
        }
        catch (Exception error) when (MissingProcessData(error))
        {
            // Some storage drivers expose health but no per-device reliability counters.
        }
    }

    private static DateTimeOffset? EventTime(JsonElement args, string name)
    {
        if (!args.TryGetProperty(name, out _)) return null;
        var input = Text(args, name, 32);
        return DateTimeOffset.Parse(input, CultureInfo.InvariantCulture, DateTimeStyles.None);
    }

    private static object Events(string channel, JsonElement args)
    {
        var record = Number(args, "record", 1, 9007199254740991);
        var before = Number(args, "before", 1, 9007199254740991);
        var level = Number(args, "level", 0, 5);
        var eventId = Number(args, "eventId", 0, 65535);
        var since = EventTime(args, "since");
        var until = EventTime(args, "until");
        var source = args.TryGetProperty("source", out _) ? Text(args, "source", 128) : "";
        if (record.HasValue && (before.HasValue || level.HasValue || eventId.HasValue ||
                                since.HasValue || until.HasValue || source.Length > 0) ||
            since.HasValue && until.HasValue && since >= until)
            throw new InvalidDataException();
        var filters = new List<string>();
        if (source.Length > 0)
        {
            if (source.Contains('\'') && source.Contains('"') || source.Any(char.IsControl))
                throw new InvalidDataException();
            var quote = source.Contains('\'') ? '"' : '\'';
            filters.Add($"Provider[@Name={quote}{source}{quote}]");
        }
        if (eventId.HasValue) filters.Add(FormattableString.Invariant($"EventID={eventId}"));
        if (level.HasValue) filters.Add(FormattableString.Invariant($"Level={level}"));
        if (before.HasValue) filters.Add(FormattableString.Invariant($"EventRecordID < {before}"));
        if (record.HasValue) filters.Add(FormattableString.Invariant($"EventRecordID={record}"));
        var dates = new List<string>();
        if (since is { } start) dates.Add(FormattableString.Invariant($"@SystemTime >= '{start.UtcDateTime:O}'"));
        if (until is { } end) dates.Add(FormattableString.Invariant($"@SystemTime < '{end.UtcDateTime:O}'"));
        if (dates.Count > 0) filters.Add($"TimeCreated[{string.Join(" and ", dates)}]");
        var xpath = filters.Count == 0 ? "*" : $"*[System[{string.Join(" and ", filters)}]]";
        using var reader = new EventLogReader(new EventLogQuery(channel, PathType.LogName, xpath)
            { ReverseDirection = true });
        var rows = new List<object>();
        var limit = record.HasValue ? 1 : 50;
        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < WmiTimeout)
        {
            using var entry = reader.ReadEvent(TimeSpan.FromSeconds(2));
            if (entry is null) return new { rows, more = false };
            if (rows.Count == limit) return new { rows, more = !record.HasValue };
            string? message = null;
            if (record.HasValue)
            {
                try { message = Bound(entry.FormatDescription(), 12000); }
                catch (EventLogException) { }
            }
            rows.Add(new
            {
                record = entry.RecordId, eventId = entry.Id, source = Bound(entry.ProviderName, 128),
                time = entry.TimeCreated?.ToUniversalTime(), level = entry.Level,
                message, xml = record.HasValue ? Bound(entry.ToXml(), 24000) : null,
            });
            if (record.HasValue) return new { rows, more = false };
        }
        return new { rows, more = rows.Count != 0 };
    }

    private static object Power(bool restart, JsonElement args)
    {
        var delay = (int)(Number(args, "seconds", 30, 300) ?? 45);
        // The Agent service already runs as LocalSystem. Enable this privilege only
        // for the fixed, non-forcing shutdown API call and then restore its state.
        using var process = Process.GetCurrentProcess();
        if (!OpenProcessToken(process.SafeHandle, 0x28, out var token))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        using (token)
        {
            if (!LookupPrivilegeValue(null, "SeShutdownPrivilege", out var luid))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            var enable = new TokenPrivileges { Count = 1, Luid = luid, Attributes = 2 };
            if (!AdjustTokenPrivileges(token, false, ref enable, Marshal.SizeOf<TokenPrivileges>(),
                out var previous, out _) || Marshal.GetLastWin32Error() != 0)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var message = restart ? "YES Desk: запланирована перезагрузка." : "YES Desk: запланировано выключение.";
                if (!InitiateSystemShutdownEx(null, message, delay, false, restart, 0x80000000))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return new { scheduled = true, seconds = delay, restart };
            }
            finally { AdjustTokenPrivileges(token, false, ref previous, Marshal.SizeOf<TokenPrivileges>(), out _, out _); }
        }
    }

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct TokenPrivileges
    {
        internal uint Count;
        internal long Luid;
        internal uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out long luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
        ref TokenPrivileges state, int size, out TokenPrivileges previous, out int returned);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool InitiateSystemShutdownEx(string? machine, string message, int seconds,
        bool force, bool reboot, uint reason);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint process, out uint session);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint timeout);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeProcessHandle handle, out long created,
        out long exited, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessCritical(SafeProcessHandle handle, [MarshalAs(UnmanagedType.Bool)] out bool critical);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessInformation(SafeProcessHandle handle, int informationClass, out uint data, uint length);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle handle, int flags, [Out] char[] path, ref int length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle handle, int exitCode);
}
