using Microsoft.Win32;
using System.Management;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
ServiceBase.Run(new AgentService());

sealed class AgentService : ServiceBase
{
    internal const string Version = "1.0.6";
    private const string CorporateSessionKey = @"SOFTWARE\YES Apart\YES Desk\CorporateSession";
    private const string ManagedPolicyKey = @"SOFTWARE\Policies\YES Apart\YES Desk\CorporateAccess";
    private static readonly string Root = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "YESDeskAgent");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private readonly CancellationTokenSource stop = new();
    private readonly SemaphoreSlim changed = new(0, 1);
    private Task? worker;

    public AgentService()
    {
        ServiceName = "YESDeskAgent";
        CanHandleSessionChangeEvent = true;
        AutoLog = false;
    }

    protected override void OnStart(string[] args) => worker = Task.Run(RunAsync);

    protected override void OnSessionChange(SessionChangeDescription change)
    {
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
        while (!stop.IsCancellationRequested)
        {
            var phase = "configuration";
            var validatedState = false;
            try
            {
                EnsureStateDirectory();
                validatedState = true;
                var config = ReadConfig();
                phase = "domain_identity";
                var guid = Guid.Parse((string)Registry.GetValue(
                    @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography", "MachineGuid", "")!);
                var machine = Wmi("SELECT Model,Domain,TotalPhysicalMemory,PartOfDomain FROM Win32_ComputerSystem",
                    "Model", "Domain", "TotalPhysicalMemory", "PartOfDomain");
                if (!bool.TryParse(machine[3], out var domainJoined) || !domainJoined)
                    throw new EnrollmentFailure("computer_not_domain_joined");
                phase = "enrollment";
                var managed = ReadManagedPolicy();
                (string Id, string Key)? identity = managed is null
                    ? null : await AutoEnrollment.ReadTransportAsync(stop.Token);
                var (token, inScope) = managed is not null && identity is { } transport
                    ? await ManagedCredentialAsync(managed, guid, transport, stop.Token)
                    : (await CredentialAsync(client, config, guid, stop.Token), true);
                phase = "inventory_collection";
                var cpu = Wmi("SELECT Name FROM Win32_Processor", "Name");
                var os = Wmi("SELECT Caption,Version FROM Win32_OperatingSystem", "Caption", "Version");
                var disks = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady)
                    .Take(32).Select(d => new { Name = d.Name, Bytes = d.TotalSize }).ToArray();
                using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint(config, "inventory"));
                request.Headers.Authorization = new("Bearer", token);
                request.Content = JsonContent.Create(new
                {
                    MachineGuid = guid, Hostname = Environment.MachineName, Domain = machine[1],
                    Model = machine[0], RamBytes = long.Parse(machine[2]), Cpu = cpu[0],
                    Os = $"{os[0]} {os[1]}", Disks = disks, Sessions = Wts.Snapshot(),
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
                if (inScope)
                    await SyncCorporateIdentityAsync(client, config, managed, guid, token, identity, stop.Token);
                WriteDeploymentStatus("inventory_accepted", (int)response.StatusCode);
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
                else
                    await changed.WaitAsync(TimeSpan.FromSeconds(delay), stop.Token);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested) { break; }
        }
    }

    private static async Task SyncCorporateIdentityAsync(HttpClient client, Config config,
        ManagedPolicy? managed, Guid guid, string token, (string Id, string Key)? identity,
        CancellationToken cancel)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = managed is null
            ? machine.OpenSubKey(CorporateSessionKey, writable: true)
            : machine.CreateSubKey(CorporateSessionKey);
        if (policy is null || managed is null && policy.GetValue("AllowUnattended") is not 1) return;
        try
        {
            var (id, key) = identity ?? await AutoEnrollment.ReadTransportAsync(cancel);
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint(config, "corporate-identity"));
            request.Headers.Authorization = new("Bearer", token);
            request.Content = JsonContent.Create(new { MachineGuid = guid, YesdeskId = id, EndpointKey = key }, options: Json);
            using var response = await client.SendAsync(request, cancel);
            response.EnsureSuccessStatusCode();
            using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
            var signingKey = body.RootElement.GetProperty("management_signing_key").GetString();
            if (signingKey?.Length != 64 || signingKey.Any(c => !char.IsAsciiHexDigitLower(c)) ||
                managed is not null && signingKey != managed.SigningKey)
                throw new InvalidDataException();
            policy.SetValue("DeviceId", guid.ToString());
            policy.SetValue("ManagementUrl", config.Api);
            policy.SetValue("ManagementSigningKey", signingKey);
            policy.SetValue("ManagedBinding", managed is null ? 0 : 1, RegistryValueKind.DWord);
        }
        catch (Exception error) when (error is EnrollmentFailure or HttpRequestException or
                                      JsonException or InvalidDataException or KeyNotFoundException ||
                                      error is OperationCanceledException && !cancel.IsCancellationRequested)
        {
            // Inventory and enrollment continue if the corporate service is disabled.
            // Every corporate connection still needs a fresh grant from Management.
            WriteStatus($"Corporate identity refresh failed ({error.GetType().Name}).");
        }
    }

    private sealed record Config(string Api, string? Broker, string? ClientCertificateIssuer);
    private sealed record ManagedPolicy(string Broker, string Issuer, string SigningKey);

    private static ManagedPolicy? ReadManagedPolicy()
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var policy = machine.OpenSubKey(ManagedPolicyKey);
        if (policy?.GetValue("Enabled") is not 1) return null;
        if (policy.GetValue("BrokerUrl") is not string broker ||
            policy.GetValue("ClientCertificateIssuer") is not string issuer || string.IsNullOrWhiteSpace(issuer) ||
            policy.GetValue("ManagementSigningKey") is not string signingKey || signingKey.Length != 64 ||
            signingKey.Any(c => !char.IsAsciiHexDigitLower(c)))
            throw new EnrollmentFailure("managed_policy_incomplete");
        ValidateHttps(broker);
        return new(broker, issuer, signingKey);
    }

    private static async Task<(string Token, bool InScope)> ManagedCredentialAsync(ManagedPolicy policy, Guid guid,
        (string Id, string Key) transport, CancellationToken cancel)
    {
        var state = Path.Combine(Root, "agent.token");
        var registered = File.Exists(state);
        var pending = Path.Combine(Root, "auto-enrollment.pending");
        var token = registered ? Unprotect(state) : PendingToken(pending);
        var hostname = Environment.MachineName;
        var (fqdn, sid) = AutoEnrollment.ReadComputerAccount(hostname);
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        var certificates = store.Certificates;
        try
        {
            var now = DateTime.Now;
            var certificate = certificates.Cast<X509Certificate2>().Where(cert =>
                cert.HasPrivateKey && cert.NotBefore <= now && cert.NotAfter > now &&
                string.Equals(cert.Issuer, policy.Issuer, StringComparison.OrdinalIgnoreCase) &&
                cert.GetNameInfo(X509NameType.DnsFromAlternativeName, false)
                    .Equals(fqdn, StringComparison.OrdinalIgnoreCase) &&
                cert.Extensions["1.3.6.1.4.1.311.25.2"] is not null &&
                cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(usage =>
                    usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2")))
                .OrderByDescending(cert => cert.NotBefore).FirstOrDefault();
            if (certificate is null) throw new EnrollmentFailure("managed_machine_certificate_unavailable");
            using var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                CheckCertificateRevocationList = true,
                UseProxy = false
            };
            handler.ClientCertificates.Add(certificate);
            using var broker = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
            var inScope = await AutoEnrollment.RegisterAsync(broker,
                new Uri(policy.Broker.TrimEnd('/') + "/managed-enroll"),
                guid, hostname, fqdn, sid, transport.Id, TokenHash(token), Json, cancel, transport.Key);
            if (!registered) File.Move(pending, state, false);
            return (token, inScope);
        }
        finally { foreach (var cert in certificates) cert.Dispose(); }
    }

    private static readonly SecurityIdentifier SystemSid = new("S-1-5-18");
    private static readonly SecurityIdentifier AdminSid = new("S-1-5-32-544");

    private static void EnsureStateDirectory()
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
            config = new Config(url, null, null);
        }
        ValidateHttps(config.Api);
        if (config.Broker is not null)
        {
            ValidateHttps(config.Broker);
            if (string.IsNullOrWhiteSpace(config.ClientCertificateIssuer)) throw new InvalidDataException();
        }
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

    private static async Task<string> CredentialAsync(HttpClient client, Config config, Guid guid, CancellationToken cancel)
    {
        var state = Path.Combine(Root, "agent.token");
        if (File.Exists(state)) return Unprotect(state);
        if (config.Broker is not null) return await BrokerCredentialAsync(config, guid, state, cancel);
        var enrollment = Path.Combine(Root, "enrollment.token");
        if (!File.Exists(enrollment))
            return await AutoCredentialAsync(client, config, guid, state, cancel);
        using var response = await client.PostAsJsonAsync(Endpoint(config, "enroll"),
            new { DeviceId = guid, EnrollmentCode = Unprotect(enrollment) }, Json, cancel);
        response.EnsureSuccessStatusCode();
        using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
        var token = body.RootElement.GetProperty("agent_token").GetString() ?? throw new InvalidDataException();
        if (token.Length != 43 || token.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '_' or '-')))
            throw new InvalidDataException();
        Protect(state, token);
        File.Delete(enrollment);
        return token;
    }

    private static async Task<string> AutoCredentialAsync(HttpClient client, Config config, Guid guid,
        string state, CancellationToken cancel)
    {
        var hostname = Environment.MachineName;
        var (fqdn, sid) = AutoEnrollment.ReadComputerAccount(hostname);
        var yesdeskId = await AutoEnrollment.ReadDeskIdAsync(cancel);
        var pending = Path.Combine(Root, "auto-enrollment.pending");
        var token = PendingToken(pending);
        await AutoEnrollment.RegisterAsync(client, Endpoint(config, "auto-enroll"), guid, hostname, fqdn, sid,
            yesdeskId, TokenHash(token), Json, cancel);
        File.Move(pending, state, false);
        return token;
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

    private static async Task<string> BrokerCredentialAsync(Config config, Guid guid, string state, CancellationToken cancel)
    {
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        var available = store.Certificates;
        try
        {
            var now = DateTime.Now;
            var matching = available.Cast<X509Certificate2>().Where(cert =>
                cert.HasPrivateKey && cert.NotBefore <= now && cert.NotAfter > now &&
                string.Equals(cert.Issuer, config.ClientCertificateIssuer, StringComparison.OrdinalIgnoreCase) &&
                cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Any(usage =>
                    usage.EnhancedKeyUsages.Cast<Oid>().Any(oid => oid.Value == "1.3.6.1.5.5.7.3.2"))).ToArray();
            if (matching.Length != 1) throw new InvalidDataException();
            using var handler = new HttpClientHandler { AllowAutoRedirect = false };
            handler.ClientCertificates.Add(matching[0]);
            using var broker = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
            var pending = state + ".pending";
            var token = PendingToken(pending);
            using var response = await broker.PostAsJsonAsync(config.Broker!.TrimEnd('/') + "/enroll",
                new { MachineGuid = guid, TokenHash = TokenHash(token) }, Json, cancel);
            response.EnsureSuccessStatusCode();
            using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
            if (!body.RootElement.GetProperty("registered").GetBoolean()) throw new InvalidDataException();
            File.Move(pending, state, false);
            return token;
        }
        finally { foreach (var cert in available) cert.Dispose(); }
    }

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

    private static void WriteDeploymentStatus(string phase, int? httpStatus, string? failure = null)
    {
        var path = Path.Combine(Root, "deployment-status.json");
        var pending = path + ".new";
        try
        {
            File.WriteAllText(pending, JsonSerializer.Serialize(new
            {
                Phase = phase, HttpStatus = httpStatus, Failure = failure, ObservedAt = DateTimeOffset.UtcNow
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
