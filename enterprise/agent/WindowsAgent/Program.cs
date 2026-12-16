using Microsoft.Win32;
using System.Buffers;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;

if (args is ["--version"])
{
    Console.WriteLine($"YES Desk Windows Agent {AgentService.Version}");
    return;
}
if (args is ["--lock-interactive-session"])
{
    Environment.ExitCode = NativeOperations.LockInteractiveDesktop() ? 0 : 1;
    return;
}
ServiceBase.Run(args is ["--maintenance-service"] ? MaintenanceService.Create(AgentService.Root, AgentService.EnsureStateDirectory) : new AgentService());

sealed class AgentService : ServiceBase
{
    internal const string Version = "4.5.8";
    private static readonly string? AgentBuild = BuildRevision();

    private static string? BuildRevision()
    {
        var info = System.Reflection.CustomAttributeExtensions
            .GetCustomAttribute<System.Reflection.AssemblyInformationalVersionAttribute>(typeof(AgentService).Assembly);
        var revision = info?.InformationalVersion.Split('+').LastOrDefault();
        return revision is { Length: 40 or 64 } && revision.All(char.IsAsciiHexDigitLower) ? revision : null;
    }

    private const string CorporateSessionKey = @"SOFTWARE\YES Apart\YES Desk\CorporateSession";
    internal static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "YESDeskAgent");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private readonly CancellationTokenSource stop = new();
    private readonly SemaphoreSlim changed = new(0, 1);
    private Task? worker;
    private long nextProgramScan;
    private InstallerEvents.Cursor? installerCursor;
    private readonly object sessionLock = new();
    private Dictionary<int, Wts.Session> observedSessions = new();
    private readonly Queue<Logoff> recentLogoffs = new();
    private readonly Queue<UsageEvent> usageEvents = new();
    private sealed record UsageEvent(Guid EventId, int SessionId, string Sid, string Username,
        DateTimeOffset LogonAt, string Transport, string Kind, DateTimeOffset ObservedAt);
    private sealed record Logoff(int SessionId, string Sid, DateTimeOffset LogonAt, DateTimeOffset EndedAt);

    public AgentService()
    {
        ServiceName = "YESDeskAgent";
        CanHandleSessionChangeEvent = true;
        AutoLog = false;
    }

    protected override void OnStart(string[] args) => worker = Task.Run(RunAsync);

    protected override void OnSessionChange(SessionChangeDescription change)
    {
        var observedAt = DateTimeOffset.UtcNow;
        var kind = change.Reason switch
        {
            SessionChangeReason.SessionLogon => "local_logon",
            SessionChangeReason.RemoteConnect => "rdp_connect",
            SessionChangeReason.RemoteDisconnect => "rdp_disconnect",
            SessionChangeReason.SessionLock => "lock",
            SessionChangeReason.SessionUnlock => "unlock",
            SessionChangeReason.SessionLogoff => "logoff",
            _ => null,
        };
        if (kind is not null)
        {
            var session = kind == "logoff" ? null : Wts.Snapshot(change.SessionId)?.FirstOrDefault();
            lock (sessionLock)
            {
                if (kind == "logoff")
                {
                    if (observedSessions.Remove(change.SessionId, out session))
                    {
                        if (recentLogoffs.Count == 128) recentLogoffs.Dequeue();
                        recentLogoffs.Enqueue(new(session.SessionId, session.Sid, session.LogonAt, observedAt));
                    }
                }
                else
                {
                    if (session is not null) observedSessions[change.SessionId] = session;
                    else if (kind == "rdp_disconnect") observedSessions.TryGetValue(change.SessionId, out session);
                }
                if (session is not null && session.LogonAt <= observedAt &&
                    (kind != "local_logon" || session.Transport == "console"))
                {
                    var transport = kind is "rdp_connect" or "rdp_disconnect" ? "rdp" : session.Transport;
                    if (usageEvents.Count == 256) usageEvents.Dequeue();
                    usageEvents.Enqueue(new(Guid.NewGuid(), session.SessionId, session.Sid,
                        session.Username, session.LogonAt, transport, kind, observedAt));
                }
            }
        }
        try { changed.Release(); } catch (SemaphoreFullException) { }
    }

    protected override void OnStop()
    {
        stop.Cancel();
        worker?.Wait(TimeSpan.FromSeconds(15));
    }

    private async Task RunAsync()
    {
        using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        { Timeout = TimeSpan.FromSeconds(12) };
        var delay = 5;
        var reportedFailure = false;
        var nextMonitoring = 0L;
        while (!stop.IsCancellationRequested)
        {
            var phase = "configuration";
            var validatedState = false;
            (Uri Url, Guid Device, string Token)? native = null;
            try
            {
                EnsureStateDirectory();
                validatedState = true;
                var config = ReadConfig();
                phase = "domain_identity";
                var guid = Guid.Parse((string)Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", "")!);
                var machine = Wmi("SELECT Model,Domain,TotalPhysicalMemory,PartOfDomain,Manufacturer FROM Win32_ComputerSystem",
                    "Model", "Domain", "TotalPhysicalMemory", "PartOfDomain", "Manufacturer");
                if (!bool.TryParse(machine[3], out var domainJoined) || !domainJoined)
                    throw new EnrollmentFailure("computer_not_domain_joined");
                phase = "enrollment";
                var (token, verifiedIdentity, authorization) = await CredentialAsync(client, config, guid, stop.Token);
                phase = "inventory_collection";
                var cpu = Wmi("SELECT Name FROM Win32_Processor", "Name");
                var os = Wmi("SELECT Caption,Version FROM Win32_OperatingSystem", "Caption", "Version");
                var disks = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady)
                    .Take(32).Select(d => new { Name = d.Name, Bytes = d.TotalSize }).ToArray();
                var sessions = Wts.Snapshot();
                Logoff[] logoffs;
                lock (sessionLock)
                {
                    if (sessions is not null)
                        observedSessions = sessions.ToDictionary(session => session.SessionId);
                    logoffs = recentLogoffs.ToArray();
                }
                using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint(config, "inventory"));
                request.Headers.Add("X-Yesdesk-Software-Identity", "1");
                request.Headers.Authorization = new("Bearer", token);
                request.Content = JsonContent.Create(new
                {
                    MachineGuid = guid, Hostname = Environment.MachineName, Domain = machine[1],
                    Model = machine[0], RamBytes = long.Parse(machine[2]), Cpu = cpu[0],
                    Os = $"{os[0]} {os[1]}", Disks = disks, Sessions = sessions, Logoffs = logoffs,
                    AgentVersion = Version,
                    Addresses = NetworkInterface.GetAllNetworkInterfaces()
                        .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up)
                        .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses)
                        .Select(address => address.Address)
                        .Where(address => !IPAddress.IsLoopback(address) && !address.IsIPv6LinkLocal)
                        .Select(address => address.ToString()).Distinct().Take(64).ToArray()
                }, options: Json);
                phase = "inventory_submission";
                using var response = await client.SendAsync(request, stop.Token);
                response.EnsureSuccessStatusCode();
                using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(stop.Token));
                if (body.RootElement.GetProperty("status").GetString() != "ok")
                    throw new InvalidDataException();
                if (sessions is not null)
                {
                    lock (sessionLock)
                    {
                        var acknowledged = logoffs.ToHashSet();
                        while (recentLogoffs.TryPeek(out var logoff) && acknowledged.Contains(logoff) &&
                               !sessions.Any(session => session.SessionId == logoff.SessionId &&
                                                        session.Sid == logoff.Sid && session.LogonAt == logoff.LogonAt))
                            recentLogoffs.Dequeue();
                    }
                }
                if (verifiedIdentity is { } transport)
                    await SyncCorporateIdentityAsync(client, config, guid, token, transport, stop.Token);
                WriteDeploymentStatus("inventory_accepted", (int)response.StatusCode, authorization: authorization);
                var softwareRefresh = body.RootElement.TryGetProperty("software_refresh_requested", out var refresh)
                    && refresh.ValueKind == JsonValueKind.True;
                if (softwareRefresh)
                {
                    nextProgramScan = 0;
                    nextMonitoring = 0;
                }
                if (Environment.TickCount64 >= nextMonitoring)
                {
                    var softwareIdentity = body.RootElement.TryGetProperty("software_identity_version", out var capability)
                        && capability.ValueKind == JsonValueKind.Number && capability.TryGetInt32(out var identityVersion)
                        && identityVersion == 1;
                    var installerEvents = body.RootElement.TryGetProperty("software_installer_events", out var eventSupport)
                        && eventSupport.ValueKind == JsonValueKind.True;
                    var nativeMetrics = body.RootElement.TryGetProperty("native_windows_version", out var version)
                        && version.ValueKind == JsonValueKind.Number && version.TryGetInt32(out var nativeVersion)
                        && nativeVersion == 1;
                    var programSizes = body.RootElement.TryGetProperty("software_program_sizes", out var sizes)
                        && sizes.ValueKind == JsonValueKind.True;
                    var expandedPrograms = body.RootElement.TryGetProperty("software_expanded_inventory", out var expanded)
                        && expanded.ValueKind == JsonValueKind.True;
                    var additionalStatus = body.RootElement.TryGetProperty("software_additional_status", out var inventoryStatus)
                        && inventoryStatus.ValueKind == JsonValueKind.True;
                    var appxDisplay = body.RootElement.TryGetProperty("software_appx_display", out var displaySupport)
                        && displaySupport.ValueKind == JsonValueKind.True;
                    nextMonitoring = Environment.TickCount64 + await ReportMonitoringAsync(
                        client, config, guid, token, long.Parse(machine[2]), machine[4], softwareIdentity,
                        installerEvents, nativeMetrics, programSizes, expandedPrograms, additionalStatus, appxDisplay, stop.Token);
                }
                if (verifiedIdentity is not null)
                    native = (Endpoint(config, $"{guid}/native-windows/"), guid, token);
                if (reportedFailure) WriteStatus("Inventory reporting recovered.");
                reportedFailure = false;
                delay = 30;
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
            catch (Exception error)
            {
                var http = error as HttpRequestException ?? error.InnerException as HttpRequestException;
                var status = (int?)http?.StatusCode;
                var reason = error is EnrollmentFailure failure ? failure.Message
                    : http?.StatusCode is null && http is not null
                    ? http.HttpRequestError.ToString()
                    : error.GetType().Name;
                if (validatedState) WriteDeploymentStatus(phase, status, reason);
                if (!reportedFailure)
                    WriteStatus($"Agent failed at {phase} ({(status is null ? reason : $"HTTP {status}: {reason}")}). The service will retry.");
                reportedFailure = true;
                delay = Math.Min(300, Math.Max(status == 429 ? 60 : 10, delay * 2));
            }
            try
            {
                if (reportedFailure)
                    await Task.Delay(TimeSpan.FromSeconds(delay + Random.Shared.Next(0, 5)), stop.Token);
                else if (native is { } connection)
                    await PollNativeUntilInventoryAsync(client, connection, delay, stop.Token);
                else
                    await changed.WaitAsync(TimeSpan.FromSeconds(delay), stop.Token);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
        }
    }

    private async Task PollNativeUntilInventoryAsync(HttpClient client,
        (Uri Url, Guid Device, string Token) connection, int seconds, CancellationToken cancel)
    {
        var deadline = Environment.TickCount64 + seconds * 1000;
        while (Environment.TickCount64 < deadline)
        {
            try
            {
                if (!await NativeJobs.PollAsync(client, connection.Url, connection.Device, connection.Token, cancel, WriteStatus, Root))
                    break;
            }
            catch (Exception error) when (!cancel.IsCancellationRequested &&
                error is HttpRequestException or JsonException or InvalidDataException or
                         FormatException or OperationCanceledException)
            {
                // A failed checkout or result upload never retries an issued job.
                break;
            }
            if (await changed.WaitAsync(TimeSpan.FromSeconds(2), cancel)) return;
        }
        var remaining = deadline - Environment.TickCount64;
        if (remaining > 0) await changed.WaitAsync(TimeSpan.FromMilliseconds(remaining), cancel);
    }

    private async Task<int> ReportMonitoringAsync(HttpClient client, Config config, Guid guid,
        string token, long ramBytes, string manufacturer, bool softwareIdentity, bool installerEvents, bool nativeMetrics,
        bool programSizes, bool expandedPrograms, bool additionalStatus, bool appxDisplay, CancellationToken cancel)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint(config, "monitoring"));
            request.Headers.Authorization = new("Bearer", token);
            UsageEvent[] batch;
            lock (sessionLock) batch = usageEvents.ToArray();
            var scanPrograms = Environment.TickCount64 >= nextProgramScan;
            var report = Monitoring.Collect(guid, ramBytes, manufacturer, batch, scanPrograms, Json, nativeMetrics,
                programSizes, expandedPrograms, WriteStatus);
            var payload = JsonSerializer.SerializeToNode(report, Json)!.AsObject();
            if (!nativeMetrics) payload.Remove("network_interfaces");
            if (appxDisplay && AgentBuild is not null) payload["agent_build"] = AgentBuild;
            if (!appxDisplay)
                foreach (var category in new[] { "programs", "additional_programs" })
                    if (payload[category] is System.Text.Json.Nodes.JsonArray entries)
                        foreach (var entry in entries)
                        {
                            entry?.AsObject().Remove("display_name");
                            entry?.AsObject().Remove("system_app");
                        }
            if (!additionalStatus) payload.Remove("additional_programs_status");
            var additionalFailed = payload["additional_programs_status"]?.GetValue<string>() == "failed";
            if (!expandedPrograms)
            {
                payload.Remove("additional_programs");
                payload.Remove("additional_programs_truncated");
                if (payload["programs"] is System.Text.Json.Nodes.JsonArray knownPrograms)
                    foreach (var entry in knownPrograms)
                    {
                        entry?.AsObject().Remove("installer_type");
                        entry?.AsObject().Remove("user_sid");
                        entry?.AsObject().Remove("package_name");
                    }
            }
            if (!softwareIdentity)
            {
                payload.Remove("software_identity_version");
                if (payload["programs"] is System.Text.Json.Nodes.JsonArray programs)
                    foreach (var program in programs) program?.AsObject().Remove("product_code");
            }
            var lastInstallerEvent = installerCursor;
            if (installerEvents)
            {
                var installerBatch = InstallerEvents.Collect(installerCursor);
                lastInstallerEvent = installerBatch.Last;
                payload["installer_events"] = JsonSerializer.SerializeToNode(installerBatch.Entries, Json);
            }
            request.Content = JsonContent.Create(payload, options: Json);
            using var response = await client.SendAsync(request, cancel);
            if (response.IsSuccessStatusCode)
            {
                installerCursor = lastInstallerEvent;
                if (scanPrograms) nextProgramScan = Environment.TickCount64 + (additionalFailed ? 60_000 : 600_000);
                var acknowledged = batch.ToHashSet();
                lock (sessionLock)
                    while (usageEvents.TryPeek(out var entry) && acknowledged.Contains(entry))
                        usageEvents.Dequeue();
                return 30000;
            }
            if (response.StatusCode == HttpStatusCode.NotFound) return 300000;
            WriteStatus($"Monitoring report failed (HTTP {(int)response.StatusCode}).");
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { throw; }
        catch (Exception error)
        {
            WriteStatus($"Monitoring report failed ({error.GetType().Name}).");
        }
        return 60000;
    }

    private static async Task SyncCorporateIdentityAsync(HttpClient client, Config config,
        Guid guid, string token, (string Id, string Key) identity, CancellationToken cancel)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint(config, "corporate-identity"));
            request.Headers.Authorization = new("Bearer", token);
            request.Content = JsonContent.Create(new
            {
                MachineGuid = guid, YesdeskId = identity.Id, EndpointKey = identity.Key
            }, options: Json);
            using var response = await client.SendAsync(request, cancel);
            response.EnsureSuccessStatusCode();
            using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
            var signingKey = body.RootElement.GetProperty("management_signing_key").GetString();
            if (signingKey?.Length != 64 || signingKey.Any(c => !char.IsAsciiHexDigitLower(c)))
                throw new InvalidDataException();
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var policy = machine.CreateSubKey(CorporateSessionKey);
            policy.SetValue("DeviceId", guid.ToString());
            policy.SetValue("ManagementUrl", config.Api);
            policy.SetValue("ManagementSigningKey", signingKey);
            policy.SetValue("ManagedBinding", 1, RegistryValueKind.DWord);
        }
        catch (Exception error) when (error is HttpRequestException or JsonException or
                                      InvalidDataException or KeyNotFoundException ||
                                      error is OperationCanceledException && !cancel.IsCancellationRequested)
        {
            WriteStatus($"Corporate identity refresh failed ({error.GetType().Name}).");
        }
    }

    private sealed record Config(string Api);

    private static readonly SecurityIdentifier SystemSid = new("S-1-5-18");
    private static readonly SecurityIdentifier AdminSid = new("S-1-5-32-544");

    internal static void EnsureStateDirectory()
    {
        var directory = new DirectoryInfo(Root);
        if (!directory.Exists)
        {
            var security = new DirectorySecurity();
            security.SetOwner(SystemSid);
            security.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { SystemSid, AdminSid })
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            directory.Create(security);
            directory.Refresh();
        }
        if (!directory.Exists || directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidDataException();
        var acl = directory.GetAccessControl();
        if (!acl.AreAccessRulesProtected || !TrustedAcl(acl)) throw new InvalidDataException();
        foreach (var file in directory.EnumerateFiles())
            if (file.Attributes.HasFlag(FileAttributes.ReparsePoint) || !TrustedAcl(file.GetAccessControl()))
                throw new InvalidDataException();
    }

    private static Config ReadConfig()
    {
        var path = Path.Combine(Root, "config.json");
        Config config;
        if (File.Exists(path))
        {
            config = JsonSerializer.Deserialize<Config>(File.ReadAllText(path), Json)
                ?? throw new InvalidDataException();
        }
        else
        {
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var enterprise = machine.OpenSubKey(@"SOFTWARE\YES Apart\YES Desk\Enterprise");
            var url = enterprise?.GetValue("ManagementUrl") as string ?? AutoEnrollment.ManagementApi;
            config = new Config(url);
        }
        ValidateHttps(config.Api);
        return config;
    }

    private static void ValidateHttps(string address)
    {
        var uri = new Uri(address);
        if (uri.Scheme != "https" || uri.UserInfo.Length + uri.Query.Length + uri.Fragment.Length != 0)
            throw new InvalidDataException();
    }

    private static bool TrustedAcl(FileSystemSecurity acl)
    {
        const string system = "S-1-5-18";
        const string admins = "S-1-5-32-544";
        return acl.GetOwner(typeof(SecurityIdentifier))?.Value is (system or admins)
            && acl.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .All(rule => rule.IdentityReference.Value is (system or admins));
    }

    private static Uri Endpoint(Config config, string path) =>
        new(config.Api.TrimEnd('/') + "/v2/agents/" + path);

    private static async Task<(string Token, (string Id, string Key)? Identity, string Authorization)> CredentialAsync(
        HttpClient client, Config config, Guid guid, CancellationToken cancel)
    {
        var state = Path.Combine(Root, "agent.token");
        var registered = File.Exists(state);
        var pending = Path.Combine(Root, "auto-enrollment.pending");
        var token = registered ? Unprotect(state) : PendingToken(pending);
        try
        {
            var identity = await AutoEnrollment.ReadTransportAsync(cancel);
            var managed = await EnrollMachineAsync(client, config, guid, token, identity, cancel);
            if (!registered) File.Move(pending, state, false);
            return (token, managed ? identity : null, managed ? "verified" : "out_of_scope");
        }
        catch (Exception error) when (registered && (error is EnrollmentFailure or HttpRequestException or
                                      JsonException or InvalidDataException ||
                                      error is OperationCanceledException && !cancel.IsCancellationRequested))
        {
            // An existing agent token still authorizes inventory. Only Kerberos can renew access.
            return (token, null, error is EnrollmentFailure failure ? failure.Message : "renewal_unavailable");
        }
    }

    private static async Task<bool> EnrollMachineAsync(HttpClient client, Config config, Guid guid, string token,
        (string Id, string Key) identity, CancellationToken cancel)
    {
        var endpoint = Endpoint(config, "managed-enroll");
        var hostname = Environment.MachineName;
        var (fqdn, sid) = AutoEnrollment.ReadComputerAccount(hostname);
        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            MachineGuid = guid, Hostname = hostname, Fqdn = fqdn, ComputerSid = sid,
            YesdeskId = identity.Id, TokenHash = TokenHash(token), EndpointKey = identity.Key,
            RequestId = Guid.NewGuid(), SentAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
        }, Json);
        using var kerberos = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
        {
            Package = "Kerberos",
            Credential = CredentialCache.DefaultNetworkCredentials,
            TargetName = "YESDesk/" + endpoint.IdnHost,
            RequiredProtectionLevel = ProtectionLevel.EncryptAndSign,
            // HTTPS authenticates Management. Enrollment sends one SSPI token
            // and the sealed payload in the same request.
            RequireMutualAuthentication = false,
        });
        var ticket = kerberos.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out var status);
        if (status != NegotiateAuthenticationStatusCode.Completed || ticket is not { Length: > 0 } ||
            !kerberos.IsAuthenticated || kerberos.Package != "Kerberos")
            throw new EnrollmentFailure(status switch
            {
                NegotiateAuthenticationStatusCode.CredentialsExpired or NegotiateAuthenticationStatusCode.ContextExpired
                    => "machine_kerberos_expired",
                NegotiateAuthenticationStatusCode.TargetUnknown => "machine_kerberos_spn_unknown",
                _ => "machine_kerberos_unavailable",
            });
        var sealedPayload = new ArrayBufferWriter<byte>();
        if (kerberos.Wrap(payload, sealedPayload, requestEncryption: true, out var encrypted) !=
            NegotiateAuthenticationStatusCode.Completed || !encrypted)
            throw new EnrollmentFailure("machine_kerberos_seal_failed");

        using var response = await client.PostAsJsonAsync(endpoint, new
        {
            Ticket = Convert.ToBase64String(ticket), Sealed = Convert.ToBase64String(sealedPayload.WrittenSpan)
        }, Json, cancel);
        if (response.StatusCode == HttpStatusCode.Forbidden)
        {
            using var denial = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
            var reason = denial.RootElement.TryGetProperty("detail", out var detail) &&
                detail.ValueKind == JsonValueKind.String && detail.GetString() == "machine_clock_skew"
                ? "machine_clock_skew" : "machine_authentication_failed";
            throw new EnrollmentFailure(reason);
        }
        response.EnsureSuccessStatusCode();
        using var result = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
        if (!result.RootElement.TryGetProperty("registered", out var confirmed) ||
            confirmed.ValueKind != JsonValueKind.True ||
            !result.RootElement.TryGetProperty("managed_access", out var managed) ||
            managed.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            throw new InvalidDataException();
        return managed.GetBoolean();
    }

    private static string PendingToken(string path)
    {
        if (!File.Exists(path))
        {
            var fresh = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
            Protect(path, fresh);
        }
        return Unprotect(path);
    }

    private static string TokenHash(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(token))).ToLowerInvariant();

    private static void Protect(string path, string token)
    {
        var pending = path + ".new";
        File.WriteAllBytes(pending, ProtectedData.Protect(Encoding.ASCII.GetBytes(token), null, DataProtectionScope.LocalMachine));
        File.Move(pending, path, true);
    }

    private static string Unprotect(string path) =>
        Encoding.ASCII.GetString(ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.LocalMachine));

    private static string[] Wmi(string query, params string[] fields)
    {
        using var search = new ManagementObjectSearcher(query) { Options = { Timeout = TimeSpan.FromSeconds(5) } };
        using var rows = search.Get();
        foreach (ManagementBaseObject row in rows)
            using (row) return fields.Select(field => Convert.ToString(row[field]) ?? "").ToArray();
        throw new InvalidDataException();
    }

    private static void WriteDeploymentStatus(string phase, int? httpStatus, string? failure = null, string? authorization = null)
    {
        var path = Path.Combine(Root, "deployment-status.json");
        var pending = path + ".new";
        try
        {
            File.WriteAllText(pending, JsonSerializer.Serialize(new
            {
                Phase = phase, HttpStatus = httpStatus, Failure = failure, CorporateAuthorization = authorization, ObservedAt = DateTimeOffset.UtcNow
            }, Json));
            File.Move(pending, path, true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private static void WriteStatus(string message)
    {
        try { System.Diagnostics.EventLog.WriteEntry("YESDeskAgent", message); }
        catch (System.ComponentModel.Win32Exception) { }
        catch (InvalidOperationException) { }
    }
}
