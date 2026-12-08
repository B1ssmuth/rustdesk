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

    internal static async Task<bool> PollAsync(HttpClient client, Uri root, Guid device, string token,
        CancellationToken stop)
    {
        var nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
        using var request = Request(new Uri(root, "poll"), token, JsonContent.Create(new { nonce }));
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(6));
        using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.Forbidden)
            return false;
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(timeout.Token);
        var bytes = new byte[EnvelopeLimit + 1];
        var length = await stream.ReadAtLeastAsync(bytes, bytes.Length, false, timeout.Token);
        if (length > EnvelopeLimit) throw new InvalidDataException();
        var reply = JsonSerializer.Deserialize<Reply>(bytes.AsSpan(0, length), Protocol);
        if (reply is null) throw new InvalidDataException();
        if (reply.Job is null) return true;
        var job = Verify(reply.Job.Payload, reply.Job.Mac, token, device, nonce,
            DateTimeOffset.UtcNow.ToUnixTimeSeconds());

        Result result;
        try
        {
            stop.ThrowIfCancellationRequested();
            if (job.Expires <= DateTimeOffset.UtcNow.ToUnixTimeSeconds()) throw new NativeFailure("timeout");
            result = new(nonce, "completed", null, NativeOperations.Execute(job));
        }
        catch (NativeFailure failure)
        {
            result = new(nonce, "failed", failure.Code, null);
        }
        catch (UnauthorizedAccessException)
        {
            result = new(nonce, "failed", "windows_permission", null);
        }
        catch (System.ComponentModel.Win32Exception error) when (error.NativeErrorCode == 5)
        {
            result = new(nonce, "failed", "windows_permission", null);
        }
        catch (TimeoutException)
        {
            result = new(nonce, "failed", "timeout", null);
        }
        catch (Exception) when (!stop.IsCancellationRequested)
        {
            result = new(nonce, "failed", "operation_failed", null);
        }

        var encoded = JsonSerializer.SerializeToUtf8Bytes(result, Protocol);
        if (encoded.Length > ResultLimit)
            encoded = JsonSerializer.SerializeToUtf8Bytes(new Result(nonce, "failed", "result_too_large", null), Protocol);
        using var completion = Request(new Uri(root, $"jobs/{job.Id}/result"), token, new ByteArrayContent(encoded));
        completion.Content!.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var posted = await client.SendAsync(completion, stop);
        posted.EnsureSuccessStatusCode();
        return true;
    }
}
