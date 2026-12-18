using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

static class NativeJobs
{
    private static readonly JsonSerializerOptions Protocol = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };
    private static readonly byte[] Prefix = "YES Desk native job v1\n"u8.ToArray();
    private const int ResultLimit = 740 * 1024;
    // A path can include up to 4,000 UTF-16 code units, escaped in signed JSON.
    private const int EnvelopeLimit = 36 * 1024;

    internal sealed record Job(Guid Id, Guid DeviceId, string Nonce, string OperatorSid, string Operation,
        JsonElement Arguments, long Expires, string? RdsRole = null);

    internal static bool RdsHost { get; set; }
    internal static bool AllowedOnRds(Job job)
    {
        if (job.RdsRole is not ("support" or "admin") ||
            job.Arguments.TryGetProperty("maintenance_ticket", out _)) return false;
        if (job.Operation == "session_notify" || job.Operation == "diagnostics" &&
            job.Arguments.GetProperty("category").GetString() == "sessions") return true;
        return job.RdsRole == "admin" && job.Operation is
            "service_list" or "service_start" or "service_stop" or "service_restart" or "service_mode" or
            "service_pause" or "service_continue" or "process_list" or "process_priority" or "process_stop" or
            "process_restart" or "events_system" or "events_application" or "events_security" or "diagnostics" or
            "network_ping" or "network_dns" or "power_restart" or "power_shutdown" or "session_disconnect" or "session_logoff";
    }

    private sealed record SignedJob(string Payload, string Mac);
    private sealed record Reply(SignedJob? Job);
    private sealed record Result(string Nonce, string Outcome, string? Code, object? Data,
        [property: System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
        int? WindowsError = null);

    internal static Job Verify(string payload, string mac, string token, Guid device, string nonce, long now)
    {
        if (payload.Length > EnvelopeLimit || mac.Length != 64) throw new InvalidDataException();
        var raw = Convert.FromBase64String(payload);
        var key = Encoding.ASCII.GetBytes(token);
        byte[] expected;
        try
        {
            using var hash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
            hash.AppendData(Prefix);
            hash.AppendData(raw);
            expected = hash.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        if (!CryptographicOperations.FixedTimeEquals(expected, Convert.FromHexString(mac)))
            throw new InvalidDataException();
        var job = JsonSerializer.Deserialize<Job>(raw, Protocol);
        if (job is null || job.Id == Guid.Empty || job.DeviceId != device || job.Nonce != nonce ||
            !NativeOperations.IsOperatorSid(job.OperatorSid) || job.Expires <= now || job.Expires > now + 15)
            throw new InvalidDataException();
        return job;
    }

    private static HttpRequestMessage Request(Uri uri, string token, HttpContent content)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    private static async Task<Reply?> ReceiveAsync(HttpClient client, Uri root, string token,
        string nonce, CancellationToken stop)
    {
        using var request = Request(new Uri(root, "poll"), token, JsonContent.Create(new { nonce }));
        request.Headers.Add("X-Yesdesk-Native-Protocol", "2");
        request.Headers.Add("X-Yesdesk-Agent-Software", "1");
        request.Headers.Add("X-Yesdesk-Agent-Files", "4");
        request.Headers.Add("X-Yesdesk-Operator-Admin", "1");
        request.Headers.Add("X-Yesdesk-Approved-Removal", "1");
        request.Headers.Add("X-Yesdesk-Session-Lock", "1");
        request.Headers.Add("X-Yesdesk-Removal-Recipes", "1");
        if (MaintenanceService.Available()) request.Headers.Add("X-Yesdesk-Maintenance", "3");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(6));
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.Forbidden)
            return null;
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
        var bytes = new byte[EnvelopeLimit + 1];
        var length = await stream.ReadAtLeastAsync(bytes, bytes.Length, false, timeout.Token);
        if (length > EnvelopeLimit) throw new InvalidDataException();
        return JsonSerializer.Deserialize<Reply>(bytes.AsSpan(0, length), Protocol) ?? throw new InvalidDataException();
    }

    private static void Diagnostic(Action<string> log, Job? job, string stage, Exception? error, string code)
    {
        // IDs and operation fields from unverified envelopes must never enter the log.
        var operation = job is not null && NativeOperations.IsKnownOperation(job.Operation) ? job.Operation : "-";
        log($"Native job id={job?.Id.ToString() ?? "-"} operation={operation} stage={stage} type={error?.GetType().Name ?? "-"} code={code} windows={NativeError(error)?.ToString() ?? "-"}");
    }

    private static int? NativeError(Exception? error)
    {
        for (var cause = error; cause is not null; cause = cause.InnerException)
        {
            if (cause is NativeFailure { WindowsError: { } known }) return known;
            if (cause is System.ComponentModel.Win32Exception win32) return win32.NativeErrorCode;
        }
        return null;
    }

    private static async Task<object> InstallAsync(HttpClient client, Uri root, Guid device, string token,
        Job job, string stateRoot, CancellationToken stop)
    {
        var package = NativeOperations.InstallPackage.Read(job.Arguments);
        NativeOperations.ValidateInstall(package);
        if (root.Scheme != Uri.UriSchemeHttps) throw new NativeFailure("installer_download");
        var path = Path.Combine(stateRoot, $"package-{job.Id:N}-{Guid.NewGuid():N}.{package.Kind}");
        var inProgress = false;
        try
        {
            using var pinned = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read,
                128 * 1024, FileOptions.Asynchronous);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
            timeout.CancelAfter(TimeSpan.FromMinutes(10));
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(root, $"jobs/{job.Id}/installer"));
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                request.Headers.Add("X-Yesdesk-Job-Nonce", job.Nonce);
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength != package.Size)
                    throw new NativeFailure("installer_integrity");
                await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
                var buffer = new byte[128 * 1024];
                var reported = Environment.TickCount64;
                long size = 0;
                while (true)
                {
                    var read = await stream.ReadAsync(buffer, timeout.Token);
                    if (read == 0) break;
                    size += read;
                    if (size > package.Size) throw new NativeFailure("installer_integrity");
                    await pinned.WriteAsync(buffer.AsMemory(0, read), timeout.Token);
                    if (Environment.TickCount64 - reported >= 2_000)
                    {
                        using var progress = Request(new Uri(root, $"jobs/{job.Id}/installer-progress"), token,
                            JsonContent.Create(new { nonce = job.Nonce, received = size }));
                        using var update = await client.SendAsync(progress, timeout.Token);
                        update.EnsureSuccessStatusCode();
                        reported = Environment.TickCount64;
                    }
                }
                await pinned.FlushAsync(timeout.Token);
                if (size != package.Size) throw new NativeFailure("installer_integrity");
            }
            catch (Exception error) when (!stop.IsCancellationRequested &&
                error is HttpRequestException or OperationCanceledException or IOException)
            {
                throw new NativeFailure("installer_download");
            }

            await pinned.DisposeAsync();
            using var immutable = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (immutable.Length != package.Size || !CryptographicOperations.FixedTimeEquals(
                    await SHA256.HashDataAsync(immutable, stop), Convert.FromHexString(package.Sha256)))
                throw new NativeFailure("installer_integrity");
            // Revalidate local policy before requesting the single-use execution permit.
            NativeOperations.ValidateInstall(package);
            using var activate = Request(new Uri(root, $"jobs/{job.Id}/installer-start"), token,
                JsonContent.Create(new { nonce = job.Nonce }));
            using var permit = await client.SendAsync(activate, stop);
            if (!permit.IsSuccessStatusCode) throw new NativeFailure("installer_authorization");
            var execution = await permit.Content.ReadFromJsonAsync<Reply>(Protocol, stop);
            if (execution?.Job is null) throw new NativeFailure("installer_authorization");
            var confirmed = Verify(execution.Job.Payload, execution.Job.Mac, token, device, job.Nonce,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds());
            if (confirmed.Id != job.Id || confirmed.Operation != job.Operation ||
                confirmed.OperatorSid != job.OperatorSid || NativeOperations.InstallPackage.Read(confirmed.Arguments) != package)
                throw new NativeFailure("installer_authorization");
            stop.ThrowIfCancellationRequested();
            return NativeOperations.InstallSoftware(package, path, confirmed.Expires, out inProgress);
        }
        finally
        {
            if (!inProgress)
            {
                try { File.Delete(path); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    internal static async Task<bool> PollAsync(HttpClient client, Uri root, Guid device, string token,
        CancellationToken stop, Action<string> log, string? stateRoot = null)
    {
        NativeOperations.CleanFinishedInstaller();
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        Reply? reply;
        try { reply = await ReceiveAsync(client, root, token, nonce, stop); }
        catch (Exception error) when (!stop.IsCancellationRequested)
        {
            Diagnostic(log, null, "receive", error, "checkout_failed");
            throw;
        }
        if (reply is null) return false;
        if (reply.Job is null) return true;
        Job job;
        try
        {
            job = Verify(reply.Job.Payload, reply.Job.Mac, token, device, nonce,
                DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        }
        catch (Exception error) when (!stop.IsCancellationRequested)
        {
            Diagnostic(log, null, "signature", error, "invalid_envelope");
            throw;
        }

        Diagnostic(log, job, "received", null, "signature_verified");
        Result result;
        try
        {
            stop.ThrowIfCancellationRequested();
            if (job.Expires <= DateTimeOffset.UtcNow.ToUnixTimeSeconds()) throw new NativeFailure("timeout");
            if (RdsHost ? !AllowedOnRds(job) : job.RdsRole is not null)
                throw new NativeFailure("windows_permission");
            Diagnostic(log, job, "started", null, "executing");
            var data = job.Operation switch
            {
                "software_install" => await InstallAsync(client, root, device, token, job,
                    stateRoot ?? throw new InvalidDataException(), stop),
                "software_candidates" when job.Arguments.TryGetProperty("operator_inventory", out var inventory) &&
                    inventory.ValueKind == JsonValueKind.True => await NativeOperations.ListRemovalForOperator(job),
                "software_remove" when job.Arguments.TryGetProperty("maintenance_ticket", out _) =>
                    await MaintenanceService.RunAsync(job, stop),
                "software_remove" => await NativeOperations.ExecuteOperatorRemoval(job),
                "file_list" or "file_change" or "file_transfer" => await NativeOperations.ExecuteOperatorFile(root, token, job, stop),
                "service_start" or "service_stop" or "service_restart" or "service_mode" or "process_restart"
                    when job.Arguments.TryGetProperty("maintenance_ticket", out _) => await MaintenanceService.RunAsync(job, stop),
                "process_list" or "process_stop" or "process_restart" or "process_priority" or "service_list" or "service_start" or
                "service_stop" or "service_restart" or "service_pause" or "service_continue" or "service_mode" =>
                    await NativeOperations.ExecuteOperatorAdministration(job),
                _ => NativeOperations.Execute(job),
            };
            result = new(nonce, "completed", null, data);
        }
        catch (NativeFailure failure)
        {
            Diagnostic(log, job, "execute", failure, failure.Code);
            result = new(nonce, "failed", failure.Code, null, failure.WindowsError);
        }
        catch (UnauthorizedAccessException error)
        {
            Diagnostic(log, job, "execute", error, "windows_permission");
            result = new(nonce, "failed", "windows_permission", null, 5);
        }
        catch (Exception error) when (NativeError(error) is > 0 and <= int.MaxValue)
        {
            var windowsError = NativeError(error);
            var code = windowsError switch
            {
                5 or 1314 => "windows_permission",
                1058 => "service_disabled",
                1060 or 1072 => "not_found",
                _ => "operation_failed",
            };
            Diagnostic(log, job, "execute", error, code);
            result = new(nonce, "failed", code, null, windowsError);
        }
        catch (OperationCanceledException error) when (!stop.IsCancellationRequested &&
            job.Operation is "file_list" or "file_change" or "file_transfer")
        {
            Diagnostic(log, job, "execute", error, "timeout");
            result = new(nonce, "failed", "timeout", null);
        }
        catch (Exception error) when (error is TimeoutException or System.ServiceProcess.TimeoutException)
        {
            Diagnostic(log, job, "execute", error, "timeout");
            result = new(nonce, "failed", "timeout", null);
        }
        catch (Exception error) when (!stop.IsCancellationRequested)
        {
            Diagnostic(log, job, "execute", error, "operation_failed");
            result = new(nonce, "failed", "operation_failed", null);
        }

        try
        {
            var encoded = JsonSerializer.SerializeToUtf8Bytes(result, Protocol);
            var limit = job.Operation is "process_list" or "service_list" ? 4 * 1024 * 1024 : ResultLimit;
            if (encoded.Length > limit)
            {
                Diagnostic(log, job, "report", null, "result_too_large");
                encoded = JsonSerializer.SerializeToUtf8Bytes(
                    new Result(nonce, "failed", "result_too_large", null), Protocol);
            }
            using var completion = Request(new Uri(root, $"jobs/{job.Id}/result"), token, new ByteArrayContent(encoded));
            completion.Content!.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            using var posted = await client.SendAsync(completion, stop);
            posted.EnsureSuccessStatusCode();
        }
        catch (Exception error) when (!stop.IsCancellationRequested)
        {
            Diagnostic(log, job, "report", error, "result_upload_failed");
            throw;
        }
        return true;
    }
}
