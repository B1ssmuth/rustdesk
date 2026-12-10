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
    private const int EnvelopeLimit = 16384;

    internal sealed record Job(Guid Id, Guid DeviceId, string Nonce, string OperatorSid, string Operation,
        JsonElement Arguments, long Expires);

    private sealed record SignedJob(string Payload, string Mac);
    private sealed record Reply(SignedJob? Job);
    private sealed record Result(string Nonce, string Outcome, string? Code, object? Data);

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
        log($"Native job id={job?.Id.ToString() ?? "-"} operation={operation} stage={stage} type={error?.GetType().Name ?? "-"} code={code}");
    }

    internal static async Task<bool> PollAsync(HttpClient client, Uri root, Guid device, string token,
        CancellationToken stop, Action<string> log)
    {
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
            Diagnostic(log, job, "started", null, "executing");
            result = new(nonce, "completed", null, NativeOperations.Execute(job));
        }
        catch (NativeFailure failure)
        {
            Diagnostic(log, job, "execute", failure, failure.Code);
            result = new(nonce, "failed", failure.Code, null);
        }
        catch (UnauthorizedAccessException error)
        {
            Diagnostic(log, job, "execute", error, "windows_permission");
            result = new(nonce, "failed", "windows_permission", null);
        }
        catch (System.ComponentModel.Win32Exception error) when (error.NativeErrorCode == 5)
        {
            Diagnostic(log, job, "execute", error, "windows_permission");
            result = new(nonce, "failed", "windows_permission", null);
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
            if (encoded.Length > ResultLimit)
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
