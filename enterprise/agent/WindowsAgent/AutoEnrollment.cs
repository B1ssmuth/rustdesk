using Microsoft.Win32;
using System.ComponentModel;
using System.Diagnostics;
using System.DirectoryServices;
using System.DirectoryServices.ActiveDirectory;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.RegularExpressions;

sealed class EnrollmentFailure(string reason, HttpRequestException? cause = null) : Exception(reason, cause);

static partial class AutoEnrollment
{
    internal const string DomainName = "mcm.ru";
    internal const string ManagementApi = "https://desk.yesapart.com/management/";

    [GeneratedRegex(@"\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z")]
    private static partial Regex HostnamePattern();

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
}
