using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Management;
using System.Runtime.InteropServices;
using System.Reflection.PortableExecutable;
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

static partial class NativeOperations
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
        "service_restart" or "service_pause" or "service_continue" or "service_mode" or "events_system" or "events_application" or
        "events_security" or "diagnostics" or "power_restart" or "power_shutdown" or
        "network_ping" or "network_dns" or "print_cancel" or "session_notify" or
        "session_disconnect" or "session_logoff" or "software_candidates" or "software_remove" or "software_install" or "file_list" or "file_change" or "file_transfer";

    internal static object Execute(NativeJobs.Job job) => job.Operation switch
    {
        "process_list" => Processes(Arguments(job.Arguments)),
        "process_stop" or "process_restart" => Stop(Arguments(job.Arguments, "pid", "started"), job.Operation == "process_restart"),
        "service_list" => Services(Arguments(job.Arguments)),
        "service_start" or "service_stop" or "service_restart" or "service_pause" or "service_continue" =>
            ChangeService(job.Operation, Arguments(job.Arguments, "service")),
        "service_mode" => ChangeService(job.Operation, Arguments(job.Arguments, "service", "mode")),
        "diagnostics" => Diagnostics(Arguments(job.Arguments, "category")),
        "file_list" => ListManagedFiles(Arguments(job.Arguments, "drive", "components"), job.Expires),
        "file_change" => ChangeManagedFile(Arguments(job.Arguments, "action", "drive", "components", "name",
            "destination", "destination_components"), job.Expires),
        "network_ping" or "network_dns" => NetworkProbe(job.Operation, Arguments(job.Arguments, "target", "scope")),
        "print_cancel" => CancelPrint(Arguments(job.Arguments, "target"), job.Expires),
        "session_notify" or "session_disconnect" or "session_logoff" =>
            ChangeSession(job.Operation, Arguments(job.Arguments, "session", "target", "message"), job.Expires),
        "software_candidates" => RemovalCandidates(Arguments(job.Arguments, "explain", "file_reasons")),
        "software_remove" => RemoveSoftware(Arguments(job.Arguments, "target"), job.Expires),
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

    private static bool ProtectedProcessFile(string path)
    {
        if (!Path.IsPathFullyQualified(path) || YesDeskBinary.IsMatch(path) || SecurityService.IsMatch(path))
            return true;
        if (!IsWindowsPath(path)) return false;
        return !new[] { "notepad.exe", "mspaint.exe", "write.exe", "calc.exe" }
            .Any(name => IsSystemExecutable(path, name));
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
                                restartReason = BareCommand(command, path!) && HasRestartContext(handle, actualSession)
                                    ? null : "restart_context";
                            }
                        }
                    }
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
                        restartable = stopReason is null && restartReason is null,
                        stop_reason = stopReason,
                        restart_reason = stopReason ?? restartReason,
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
                            session = ProcessField<int?>(() => process.SessionId),
                            stop_reason = "process_changed", restart_reason = "restart_context",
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
        if (!ProcessIdToSessionId(pid, out session) || session == 0 ||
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
            if (!BareCommand(row?["CommandLine"] as string, path!)) throw new NativeFailure("restart_context");
            return Restart(handle, session, path!);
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

    private static bool HasRestartContext(SafeProcessHandle process, uint session)
    {
        if (!OpenProcessToken(process, 0xA, out var token)) return false;
        using (token) return ProcessField<bool?>(() => MatchesInteractiveUser(token, session)) == true;
    }

    private static bool MatchesInteractiveUser(SafeAccessTokenHandle token, uint session)
    {
        if (!PlainUserToken(token) || !WTSQueryUserToken(session, out var interactive)) return false;
        using (interactive)
        using (var original = new WindowsIdentity(token.DangerousGetHandle()))
        using (var user = new WindowsIdentity(interactive.DangerousGetHandle()))
            return original.User is { } sid && !sid.IsWellKnown(WellKnownSidType.LocalSystemSid) && sid == user.User;
    }

    private static object Restart(SafeProcessHandle process, uint session, string path)
    {
        // Work from the verified process handle and its actual token. The request
        // supplies neither an executable, arguments, nor a user identity.
        if (!OpenProcessToken(process, 0xA, out var token))
            throw new NativeFailure("restart_context");
        using (token)
        {
            if (!MatchesInteractiveUser(token, session)) throw new NativeFailure("restart_context");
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
                    if (!CreateProcessAsUser(primary, path, new StringBuilder("\"" + path + "\""),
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
        using var query = Query("SELECT Name,DisplayName,Description,State,StartMode,DelayedAutoStart,PathName,StartName,ProcessId FROM Win32_Service");
        using var entries = query.Get();
        var rows = new List<object>();
        foreach (ManagementObject service in entries)
        {
            using (service)
            {
                if (rows.Count >= 512) return new { rows, truncated = true };
                var name = service["Name"] as string;
                var actions = new Dictionary<string, string?>();
                string[] operations = ["start", "stop", "restart", "pause", "continue", "mode"];
                string[]? dependencies = null;
                if (name is not null && ServiceName.IsMatch(name))
                {
                    using var controller = new ServiceController(name);
                    var protectedService = ProcessField<bool?>(() => IsProtectedService(name, service["PathName"] as string, controller));
                    foreach (var operation in operations)
                        actions[operation] = protectedService switch
                        {
                            false => ServiceDecision(controller, name, operation, ServiceMode(service)),
                            true => "protected",
                            null => "windows_permission",
                        };
                    dependencies = ProcessField(() => ServiceDependencies(controller));
                }
                else
                    foreach (var operation in operations) actions[operation] = "protected";
                rows.Add(new
                {
                    name = Bound(name, 192), manageable = actions.ContainsValue(null), actions,
                    display = Bound(service["DisplayName"] as string, 256),
                    description = Bound(service["Description"] as string, 512),
                    status = service["State"] as string, mode = ProcessField(() => ServiceMode(service)),
                    account = Bound(service["StartName"] as string, 192),
                    path = Bound(service["PathName"] as string, 512),
                    pid = ProcessNumber(service, "ProcessId"),
                    dependencies,
                });
            }
        }
        return new { rows, truncated = false };
    }

    private static bool IsProtectedService(string name, string? image, ServiceController controller)
    {
        if (ProtectedServices.Contains(name) || YesDeskBinary.IsMatch(name) || SecurityService.IsMatch(name) ||
            (controller.ServiceType & (ServiceType.Win32OwnProcess | ServiceType.Win32ShareProcess)) == 0)
            return true;
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name);
        if (key is null || key.GetValue("LaunchProtected") is int launchProtected && launchProtected != 0)
            return true;
        var executable = Executable.Match(Environment.ExpandEnvironmentVariables(image ?? ""));
        if (!executable.Success) return true;
        var path = executable.Groups[2].Value + executable.Groups[3].Value;
        if (!ProtectedFile(path))
        {
            using var hostedParameters = key.OpenSubKey("Parameters");
            return hostedParameters?.GetValue("ServiceDll") is string module && ProtectedFile(module);
        }
        // These ordinary inbox services remain subject to SCM rights and dependency checks.
        if (name.Equals("Spooler", StringComparison.OrdinalIgnoreCase) && IsSystemExecutable(path, "spoolsv.exe") ||
            name.Equals("WSearch", StringComparison.OrdinalIgnoreCase) && IsSystemExecutable(path, "SearchIndexer.exe"))
            return false;
        if (!IsSystemExecutable(path, "svchost.exe")) return true;
        var dll = name.ToLowerInvariant() switch
        {
            "audiosrv" => "Audiosrv.dll",
            "audioendpointbuilder" => "AudioEndpointBuilder.dll",
            "sysmain" => "sysmain.dll",
            _ => null,
        };
        if (dll is null) return true;
        using var parameters = key.OpenSubKey("Parameters");
        return parameters?.GetValue("ServiceDll") is not string hosted || !IsSystemExecutable(hosted, dll);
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

    private static string? ServiceDecision(ServiceController controller, string name, string action, string? mode)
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
            if (access == 0) return "service_state";
            if ((action is "stop" or "restart") && HasRunningDependents(controller))
                return "service_dependents";
            using var manager = OpenSCManager(null, null, 1);
            if (manager.IsInvalid) return "windows_permission";
            using var handle = OpenService(manager, name, access);
            return handle.IsInvalid ? "windows_permission" : null;
        }
        catch (Exception error) when (MissingProcessData(error)) { return "windows_permission"; }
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

    private static object ChangeService(string operation, JsonElement args)
    {
        var name = Text(args, "service", 128);
        if (!ServiceName.IsMatch(name)) throw new InvalidDataException();
        using var query = Query($"SELECT * FROM Win32_Service WHERE Name='{name}'");
        using var entries = query.Get();
        using var entry = entries.Cast<ManagementObject>().SingleOrDefault() ?? throw new NativeFailure("not_found");
        using var controller = new ServiceController(name);
        if (IsProtectedService(name, entry["PathName"] as string, controller)) throw new NativeFailure("protected");
        var reason = ServiceDecision(controller, name, operation["service_".Length..], ServiceMode(entry));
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
            using var input = entry.GetMethodParameters("ChangeStartMode");
            input["StartMode"] = mode == "DelayedAuto" ? "Automatic" : mode;
            using var response = entry.InvokeMethod("ChangeStartMode", input, new InvokeMethodOptions { Timeout = WmiTimeout });
            var status = Convert.ToUInt32(response?["ReturnValue"] ?? 1);
            if (status != 0) throw new NativeFailure(status == 2 ? "windows_permission" : "operation_failed");
            if (mode is "Automatic" or "DelayedAuto")
            {
                using var manager = OpenSCManager(null, null, 1);
                if (manager.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                using var handle = OpenService(manager, name, 0x02);
                if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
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
