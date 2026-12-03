using Microsoft.Win32;
using System.ComponentModel;
using System.Diagnostics;
using System.DirectoryServices;
using System.DirectoryServices.ActiveDirectory;
using System.Net.Http.Json;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.RegularExpressions;

sealed class EnrollmentFailure(string reason, HttpRequestException? cause = null) : Exception(reason, cause);

static partial class AutoEnrollment
{
    internal const string DomainName = "mcm.ru";
    internal const string ManagementApi = "https://desk.yesapart.com/management/";

    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z")]
    private static partial Regex HostnamePattern();

    [GeneratedRegex(@"\A[A-Za-z0-9_-]{4,32}\z")]
    private static partial Regex DeskIdPattern();

    internal static (string Fqdn, string ComputerSid) ReadComputerAccount(string hostname)
    {
        if (!HostnamePattern().IsMatch(hostname)) throw new EnrollmentFailure("invalid_hostname");
        try
        {
            using var domain = Domain.GetComputerDomain();
            if (!string.Equals(domain.Name, DomainName, StringComparison.OrdinalIgnoreCase))
                throw new EnrollmentFailure("computer_outside_mcm_domain");
            using var directory = domain.GetDirectoryEntry();
            directory.AuthenticationType = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;
            using var search = new DirectorySearcher(directory,
                $"(&(objectCategory=computer)(sAMAccountName={hostname}$))", ["dNSHostName", "objectSid"])
            {
                ClientTimeout = TimeSpan.FromSeconds(10),
                ServerTimeLimit = TimeSpan.FromSeconds(8),
                ReferralChasing = ReferralChasingOption.None,
                SizeLimit = 2
            };
            using var results = search.FindAll();
            if (results.Count != 1) throw new EnrollmentFailure("domain_account_unavailable");
            var properties = results[0].Properties;
            if (properties["dnshostname"].Count != 1 || properties["objectsid"].Count != 1 ||
                properties["dnshostname"][0] is not string fqdn || properties["objectsid"][0] is not byte[] sid)
                throw new EnrollmentFailure("domain_account_unavailable");
            return (fqdn.TrimEnd('.').ToLowerInvariant(), new SecurityIdentifier(sid, 0).Value);
        }
        catch (Exception error) when (error is ActiveDirectoryOperationException or ActiveDirectoryObjectNotFoundException
                                     or System.Runtime.InteropServices.COMException)
        {
            throw new EnrollmentFailure("domain_account_unavailable");
        }
    }

    internal static Task<string> ReadDeskIdAsync(CancellationToken cancel) =>
        ReadServiceIdentityAsync("--yesdesk-service-id", DeskIdPattern(), cancel);

    internal static async Task<(string Id, string Key)> ReadTransportAsync(CancellationToken cancel)
    {
        var result = await ReadServiceIdentityAsync("--yesdesk-service-identity",
            new Regex(@"\A[A-Za-z0-9_-]{4,32} [0-9a-f]{64}\z", RegexOptions.CultureInvariant), cancel);
        var parts = result.Split(' ');
        return (parts[0], parts[1]);
    }

    private static async Task<string> ReadServiceIdentityAsync(string argument, Regex pattern, CancellationToken cancel)
    {
        using var service = new ServiceController("YES Desk");
        try
        {
            if (service.Status != ServiceControllerStatus.Running)
                throw new EnrollmentFailure("client_service_not_ready");
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\YES Apart\YES Desk\Installer");
            var directory = key?.GetValue("InstallLocation") as string;
            var executable = key?.GetValue("ExecutableName") as string;
            if (directory is null || !Path.IsPathFullyQualified(directory) || string.IsNullOrEmpty(executable) ||
                Path.GetFileName(executable) != executable)
                throw new EnrollmentFailure("client_service_not_ready");
            using var process = Process.Start(new ProcessStartInfo(Path.Combine(directory, executable), argument)
            {
                WorkingDirectory = directory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true
            }) ?? throw new EnrollmentFailure("client_service_not_ready");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            try
            {
                var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
                await process.WaitForExitAsync(timeout.Token);
                var id = (await output).Trim();
                if (process.ExitCode == 0 && pattern.IsMatch(id)) return id;
            }
            catch (OperationCanceledException)
            {
                try { process.Kill(); } catch (InvalidOperationException) { }
                cancel.ThrowIfCancellationRequested();
            }
            throw new EnrollmentFailure("client_service_id_not_ready");
        }
        catch (Exception error) when (error is InvalidOperationException or Win32Exception)
        {
            throw new EnrollmentFailure("client_service_not_ready");
        }
    }

    internal static async Task<bool> RegisterAsync(HttpClient client, Uri endpoint, Guid guid, string hostname,
        string fqdn, string computerSid, string yesdeskId, string tokenHash, JsonSerializerOptions json,
        CancellationToken cancel, string? endpointKey = null)
    {
        var payload = new Dictionary<string, object>
        {
            ["machine_guid"] = guid, ["hostname"] = hostname, ["fqdn"] = fqdn,
            ["computer_sid"] = computerSid, ["yesdesk_id"] = yesdeskId, ["token_hash"] = tokenHash
        };
        if (endpointKey is not null) payload["endpoint_key"] = endpointKey;
        using var response = await client.PostAsJsonAsync(endpoint, payload, json, cancel);
        try { response.EnsureSuccessStatusCode(); }
        catch (HttpRequestException error)
        {
            var reason = (int)response.StatusCode switch
            {
                403 => "enrollment_forbidden",
                409 => "device_identity_conflict",
                413 => "enrollment_body_too_large",
                422 => "invalid_enrollment_identity",
                429 => "enrollment_rate_limited",
                503 => "management_or_directory_unavailable",
                _ => "enrollment_http_error"
            };
            // Accept diagnostic codes only from the known API vocabulary.
            if ((int)response.StatusCode is 403 or 503 &&
                response.Content.Headers.ContentType?.MediaType == "application/json")
            {
                try
                {
                    using var errorBody = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
                    if (errorBody.RootElement.ValueKind == JsonValueKind.Object &&
                        errorBody.RootElement.TryGetProperty("detail", out var detail) &&
                        detail.ValueKind == JsonValueKind.String && detail.GetString() is
                            "directory_identity_mismatch" or "directory_snapshot_unavailable" or
                            "source_not_allowed" or "enrollment_disabled" or "database_unavailable")
                        reason = detail.GetString()!;
                }
                catch (JsonException) { }
            }
            throw new EnrollmentFailure(reason, error);
        }
        using var body = JsonDocument.Parse(await response.Content.ReadAsStreamAsync(cancel));
        if (!body.RootElement.GetProperty("registered").GetBoolean())
            throw new EnrollmentFailure("invalid_enrollment_response");
        return body.RootElement.TryGetProperty("managed_access", out var managedAccess) && managedAccess.GetBoolean();
    }
}
