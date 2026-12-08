using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

sealed class NativeFailure(string code) : Exception
{
    internal string Code { get; } = code;
}

static class NativeOperations
{
    private static readonly Regex ServiceName = new(@"\A[a-zA-Z0-9_.\- ]{1,128}\z", RegexOptions.CultureInvariant);
    private static readonly Regex OperatorSid = new(@"\AS-1-[0-9]+(?:-[0-9]+){1,15}\z", RegexOptions.CultureInvariant);
    private static readonly Regex Generation = new(@"\A[0-9]{20}\z", RegexOptions.CultureInvariant);
    private static readonly Regex YesDeskBinary = new(@"yes[\s_-]*(?:desk|itech)|rustdesk|hbbclient",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex Executable = new("^(\"([a-z]:\\\\[^\"]+?\\.exe)\"|([a-z]:\\\\[^\\s\"]+?\\.exe))(?:\\s|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex SecurityService = new(
        @"defender|endpoint|antivirus|kaspersky|crowdstrike|sentinelone|sophos|symantec|eset|trendmicro|cylance|carbonblack|forti|ciscoamp|trellix|mcafee|bitdefender|malwarebytes|tanium|zscaler|threat|cortex|falcon",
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
        "process_list" or "process_stop" or "process_restart" or "service_list" or "service_start" or "service_stop" or
        "service_restart" or "service_mode" or "events_system" or "events_application" or
        "events_security" or "power_restart" or "power_shutdown";

    internal static object Execute(NativeJobs.Job job) => job.Operation switch
    {
        "process_list" => Processes(Arguments(job.Arguments)),
        "process_stop" or "process_restart" => Stop(Arguments(job.Arguments, "pid", "started"), job.Operation == "process_restart"),
        "service_list" => Services(Arguments(job.Arguments)),
        "service_start" or "service_stop" or "service_restart" =>
            ChangeService(job.Operation, Arguments(job.Arguments, "service")),
        "service_mode" => ChangeService(job.Operation, Arguments(job.Arguments, "service", "mode")),
        "events_system" => Events("System", EventArgs(job.Arguments)),
        "events_application" => Events("Application", EventArgs(job.Arguments)),
        "events_security" => Events("Security", EventArgs(job.Arguments)),
        "power_restart" => Power(true, Arguments(job.Arguments)),
        "power_shutdown" => Power(false, Arguments(job.Arguments)),
        _ => throw new InvalidDataException(),
    };

    private static ManagementObjectSearcher Query(string query) =>
        new(new ManagementScope(@"\\.\root\cimv2"), new ObjectQuery(query),
            new System.Management.EnumerationOptions { Timeout = WmiTimeout, ReturnImmediately = true, Rewindable = false });

    private static string? Bound(string? value, int limit) =>
        value?.Length > limit ? value[..limit] : value;

    private static string Stamp(DateTime value) =>
        value.ToUniversalTime().ToString("yyyyMMddHHmmssffffff", CultureInfo.InvariantCulture);

    private static bool ProtectedFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path)) return true;
        var system = Path.TrimEndingDirectorySeparator(
            Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows)));
        return Path.GetFullPath(path).StartsWith(system + Path.DirectorySeparatorChar,
                   StringComparison.OrdinalIgnoreCase) || YesDeskBinary.IsMatch(path) || SecurityService.IsMatch(path);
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
        if (ProtectedFile(path) || path is null || SecurityService.IsMatch(path) ||
            !string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
            return false;
        var full = Path.GetFullPath(path);
        if (!new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
            .Select(Environment.GetFolderPath).Where(folder => folder.Length != 0)
            .Any(folder => full.StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
            return false;
        return approved.Contains(full, StringComparer.OrdinalIgnoreCase);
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
        var truncated = false;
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
                        truncated = true;
                        break;
                    }
                    if (ProcessNumber(entry, "ProcessId") is not { } pid) continue;
                    var file = ProcessField(() => entry["ExecutablePath"] as string);
                    var started = ProcessField(() => entry["CreationDate"] is string creation
                        ? Stamp(ManagementDateTimeConverter.ToDateTime(creation)) : null);
                    var session = ProcessNumber(entry, "SessionId");
                    var mayStop = pid > 4 && session is > 0 &&
                        ProcessField<bool?>(() => !ProtectedFile(file)) == true;
                    rows.Add(new
                    {
                        pid, name = Bound(ProcessField(() => entry["Name"] as string), 256),
                        path = Bound(file, 512),
                        user = Bound(timer.Elapsed < TimeSpan.FromSeconds(12) ? Owner(entry) : null, 256),
                        cpu = usage.TryGetValue(pid, out var value) ? Math.Round(value, 1) : (double?)null,
                        ram = ProcessField<ulong?>(() => entry["WorkingSetSize"] is { } memory
                            ? Convert.ToUInt64(memory) : null),
                        started_at = started,
                        started = mayStop ? started : null,
                        restartable = mayStop && started is not null &&
                            ProcessField<bool?>(() => Restartable(file, approvedRestarts)) == true,
                    });
                }
            }
        }
        catch (Exception error) when (MissingProcessData(error))
        {
            truncated = true;
            if (rows.Count == 0)
            {
                // Enumeration itself can fail when WMI is unavailable. Use the
                // local process list without issuing any termination targets.
                var processes = Process.GetProcesses();
                try
                {
                    foreach (var process in processes.Take(512))
                    {
                        rows.Add(new
                        {
                            pid = process.Id, name = ProcessField(() => process.ProcessName),
                            path = (string?)null, user = (string?)null,
                            cpu = (double?)null, ram = ProcessField<long?>(() => process.WorkingSet64),
                            started_at = ProcessField(() => Stamp(process.StartTime)), started = (string?)null,
                        });
                    }
                }
                finally
                {
                    foreach (var process in processes) process.Dispose();
                }
            }
        }
        return new { rows, truncated };
    }

    private static object Stop(JsonElement args, bool restart)
    {
        var pid = (int)(Number(args, "pid", 5, int.MaxValue) ?? throw new InvalidDataException());
        var expected = Text(args, "started", 20);
        if (!Generation.IsMatch(expected)) throw new InvalidDataException();
        const uint access = 0x00100000 | 0x1000 | 0x0001; // synchronize, query, terminate
        using var handle = OpenProcess(access, false, (uint)pid);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            if (error == 87) throw new NativeFailure("process_changed");
            throw new Win32Exception(error);
        }
        if (!GetProcessTimes(handle, out var creation, out _, out _, out _) ||
            Stamp(DateTime.FromFileTimeUtc(creation)) != expected || WaitForSingleObject(handle, 0) != 258)
            throw new NativeFailure("process_changed");
        if (!ProcessIdToSessionId((uint)pid, out var session) || session == 0 ||
            !IsProcessCritical(handle, out var critical) || critical)
            throw new NativeFailure("protected");
        var buffer = new char[32768];
        var size = buffer.Length;
        if (!QueryFullProcessImageName(handle, 0, buffer, ref size) || ProtectedFile(new string(buffer, 0, size)))
            throw new NativeFailure("protected");
        var path = new string(buffer, 0, size);
        if (restart)
        {
            if (!Restartable(path, RestartPaths())) throw new NativeFailure("restart_unsupported");
            return Restart(handle, session, path);
        }
        Terminate(handle);
        return new { stopped = true };
    }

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

    private static object Restart(SafeProcessHandle process, uint session, string path)
    {
        // Work from the verified process handle and its actual token. The request
        // supplies neither an executable, arguments, nor a user identity.
        if (!OpenProcessToken(process, 0xA, out var token))
            throw new NativeFailure("restart_context");
        using (token)
        {
            if (!WTSQueryUserToken(session, out var interactive))
                throw new NativeFailure("restart_context");
            using (interactive)
            using (var original = new WindowsIdentity(token.DangerousGetHandle()))
            using (var user = new WindowsIdentity(interactive.DangerousGetHandle()))
            {
                if (!PlainUserToken(token) || original.User is null || original.User.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                    original.User != user.User)
                    throw new NativeFailure("restart_context");
            }
            if (!DuplicateTokenEx(token, 0xB, IntPtr.Zero, 2, 1, out var primary))
                throw new NativeFailure("restart_context");
            using (primary)
            {
                if (!CreateEnvironmentBlock(out var environment, primary, false))
                    throw new NativeFailure("restart_context");
                try
                {
                    if (WaitForSingleObject(process, 0) != 258)
                        throw new NativeFailure("process_changed");
                    var startup = new StartupInfo
                    {
                        Size = Marshal.SizeOf<StartupInfo>(),
                        Desktop = @"winsta0\default",
                    };
                    Terminate(process);
                    if (!CreateProcessAsUser(primary, path, new StringBuilder(""" + path + """),
                        IntPtr.Zero, IntPtr.Zero, false, 0x400, environment,
                        Path.GetDirectoryName(path), ref startup, out var launched))
                        throw new NativeFailure("restart_launch_failed");
                    using var child = new SafeProcessHandle(launched.Process, ownsHandle: true);
                    CloseHandle(launched.Thread);
                    if (WaitForSingleObject(child, 250) != 258)
                        throw new NativeFailure("restart_launch_failed");
                    return new { restarted = true, pid = launched.Pid };
                }
                finally { DestroyEnvironmentBlock(environment); }
            }
        }
    }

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

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQueryUserToken(uint session, out SafeAccessTokenHandle token);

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

    private static string? ServiceMode(ManagementObject service) =>
        service["DelayedAutoStart"] is true && (string?)service["StartMode"] == "Auto"
            ? "DelayedAuto" : service["StartMode"] as string;

    private static object Services(JsonElement _)
    {
        using var query = Query("SELECT Name,DisplayName,Description,State,StartMode,DelayedAutoStart,PathName FROM Win32_Service");
        using var entries = query.Get();
        var rows = new List<object>();
        foreach (ManagementObject service in entries)
        {
            using (service)
            {
                if (rows.Count >= 512) return new { rows, truncated = true };
                var name = service["Name"] as string;
                var manageable = name is not null && ServiceName.IsMatch(name) &&
                    ProcessField<bool?>(() =>
                    {
                        using var controller = new ServiceController(name);
                        return !IsProtectedService(name, service["PathName"] as string, controller);
                    }) == true;
                rows.Add(new
                {
                    name = Bound(name, 192), manageable, display = Bound(service["DisplayName"] as string, 256),
                    description = Bound(service["Description"] as string, 512),
                    status = service["State"] as string, mode = ProcessField(() => ServiceMode(service)),
                });
            }
        }
        return new { rows, truncated = false };
    }

    private static bool IsProtectedService(string name, string? image, ServiceController controller)
    {
        if (ProtectedServices.Contains(name) || YesDeskBinary.IsMatch(name) || SecurityService.IsMatch(name) ||
            controller.ServiceType != ServiceType.Win32OwnProcess || controller.DependentServices.Length != 0)
            return true;
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name);
        if (key is null || key.GetValue("LaunchProtected") is int launchProtected && launchProtected != 0)
            return true;
        var executable = Executable.Match(Environment.ExpandEnvironmentVariables(image ?? ""));
        if (!executable.Success) return true;
        var path = executable.Groups[2].Value + executable.Groups[3].Value;
        return ProtectedFile(path) || SecurityService.IsMatch(path);
    }

    private static object ChangeService(string operation, JsonElement args)
    {
        var name = Text(args, "service", 128);
        if (!ServiceName.IsMatch(name)) throw new InvalidDataException();
        using var query = Query($"SELECT * FROM Win32_Service WHERE Name='{name}'");
        using var entries = query.Get();
        using var entry = entries.Cast<ManagementObject>().SingleOrDefault() ?? throw new NativeFailure("not_found");
        using var controller = new ServiceController(name);
        if (IsProtectedService(name, entry["PathName"] as string, controller)) throw new NativeFailure("protected");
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
            using var input = entry.GetMethodParameters("ChangeStartMode");
            input["StartMode"] = mode == "DelayedAuto" ? "Automatic" : mode;
            using var response = entry.InvokeMethod("ChangeStartMode", input, new InvokeMethodOptions { Timeout = WmiTimeout });
            var status = Convert.ToUInt32(response?["ReturnValue"] ?? 1);
            if (status != 0) throw new NativeFailure(status == 2 ? "windows_permission" : "operation_failed");
            if (mode is "Automatic" or "DelayedAuto")
            {
                using var handle = controller.ServiceHandle;
                var delayed = mode == "DelayedAuto" ? 1 : 0;
                if (!ChangeServiceConfig2(handle, 3, ref delayed))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
            }
            entry.Get();
            if (ServiceMode(entry) != (mode == "Automatic" ? "Auto" : mode))
                throw new NativeFailure("operation_failed");
        }
        controller.Refresh();
        return new { changed = true, status = controller.Status.ToString(), mode = ServiceMode(entry) };
    }

    [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true)]
    private static extern bool ChangeServiceConfig2(SafeHandle service, uint level, ref int enabled);

    private static JsonElement EventArgs(JsonElement args) =>
        Arguments(args, "source", "eventId", "level", "since", "until", "before", "record");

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

    private static object Power(bool restart, JsonElement unused)
    {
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
                const int delay = 45;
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

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle handle, int flags, [Out] char[] path, ref int length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle handle, int exitCode);
}
