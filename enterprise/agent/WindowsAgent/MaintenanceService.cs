using Microsoft.Win32;
using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Text.Json.Serialization;

sealed class MaintenanceService(string stateDirectory, Action ensureStateDirectory) : ServiceBase
{
    internal const string Name = "YESDeskMaintenance";
    private const string Pipe = "YESDesk-maintenance-v1";
    private const string Policy = @"SOFTWARE\YES Apart\YES Desk\Maintenance";
    private const string Binding = @"SOFTWARE\YES Apart\YES Desk\CorporateSession";
    private const int MessageLimit = 8192;
    private static readonly JsonSerializerOptions Protocol = new(JsonSerializerDefaults.Web)
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    internal sealed record Ticket(string Payload, string Signature);
    internal sealed record Command(Guid Id, Guid DeviceId, string OperatorSid, string Operation,
        JsonElement Arguments, long Expires);
    private sealed record Reply(string ExecutorSid, JsonElement? Data, string? Code, int? WindowsError);

    private readonly CancellationTokenSource stop = new();

    protected override void OnStart(string[] args)
    {
        _ = Task.Run(() => ServeAsync(stop.Token));
    }

    internal static ServiceBase Create(string stateDirectory, Action ensureStateDirectory) =>
        new MaintenanceService(stateDirectory, ensureStateDirectory) { ServiceName = Name };
    protected override void OnStop() => stop.Cancel();

    private static string? ReadPolicyValue(string path, string name)
    {
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = machine.OpenSubKey(path);
        return key?.GetValue(name) as string;
    }

    private static ECDsa OpenKey()
    {
        var encoded = ReadPolicyValue(Policy, "PublicKey");
        if (encoded is null || encoded.Length > 256) throw new InvalidDataException();
        var key = ECDsa.Create();
        try
        {
            var bytes = Convert.FromBase64String(encoded);
            key.ImportSubjectPublicKeyInfo(bytes, out var length);
            if (length != bytes.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new InvalidDataException();
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    internal static bool Available()
    {
        try
        {
            using var key = OpenKey();
            using var controller = new ServiceController { ServiceName = Name };
            _ = controller.Status;
            return true;
        }
        catch (Exception error) when (error is InvalidDataException or InvalidOperationException or
                                      FormatException or CryptographicException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static Command Verify(Ticket ticket, ECDsa key, Guid deviceId, long now)
    {
        if (ticket.Payload is not { Length: > 0 and <= 4096 } || ticket.Signature is not { Length: > 0 and <= 128 })
            throw new InvalidDataException();
        var payload = Convert.FromBase64String(ticket.Payload);
        var signature = Convert.FromBase64String(ticket.Signature);
        if (!key.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            throw new InvalidDataException();
        var command = JsonSerializer.Deserialize<Command>(payload, Protocol) ?? throw new InvalidDataException();
        if (command.Id == Guid.Empty || command.DeviceId != deviceId ||
            !NativeOperations.IsOperatorSid(command.OperatorSid) ||
            command.Expires <= now || command.Expires > now + 15 ||
            command.Operation is not ("service_start" or "service_stop" or "service_restart" or "service_mode" or "software_remove" or "process_restart"))
            throw new InvalidDataException();
        return command;
    }

    internal static async Task<object> RunAsync(NativeJobs.Job job, CancellationToken stop)
    {
        if (!Available()) throw new NativeFailure("maintenance_unavailable");
        var ticket = job.Arguments.GetProperty("maintenance_ticket").Deserialize<Ticket>(Protocol)
            ?? throw new InvalidDataException();
        using var key = OpenKey();
        var command = Verify(ticket, key, job.DeviceId, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        if (command.Id != job.Id || command.Operation != job.Operation || command.OperatorSid != job.OperatorSid)
            throw new InvalidDataException();
        using var service = new ServiceController { ServiceName = Name };
        if (service.Status == ServiceControllerStatus.Stopped) service.Start();
        using var channel = new NamedPipeClientStream(".", Pipe, PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        await channel.ConnectAsync(5000, stop);
        await SendAsync(channel, ticket, stop);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timeout.CancelAfter(TimeSpan.FromSeconds(job.Operation == "software_remove" ? 150 : 55));
        var reply = await ReceiveAsync<Reply>(channel, timeout.Token);
        if (reply.ExecutorSid != "S-1-5-18") throw new InvalidDataException();
        if (reply.Code is string failure) throw new NativeFailure(failure, reply.WindowsError);
        return reply.Data ?? throw new InvalidDataException();
    }

    private async Task ServeAsync(CancellationToken stop)
    {
        while (!stop.IsCancellationRequested)
        {
            try
            {
                // In addition to kernel SID checking, every request needs the
                // separately signed, device-bound maintenance authorization.
                using var channel = new NamedPipeServerStream(Pipe, PipeDirection.InOut, 1,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await channel.WaitForConnectionAsync(stop);
                using var input = CancellationTokenSource.CreateLinkedTokenSource(stop);
                input.CancelAfter(TimeSpan.FromSeconds(5));
                var ticket = await ReceiveAsync<Ticket>(channel, input.Token);
                var reply = Execute(ticket);
                using var output = CancellationTokenSource.CreateLinkedTokenSource(stop);
                output.CancelAfter(TimeSpan.FromSeconds(5));
                await SendAsync(channel, reply, output.Token);
            }
            catch (Exception error) when (error is IOException or OperationCanceledException or JsonException)
            {
                if (stop.IsCancellationRequested) return;
            }
        }
    }

    private Reply Execute(Ticket ticket)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var executor = identity.User?.Value ?? "";
        try
        {
            if (!identity.IsSystem || !Guid.TryParse(ReadPolicyValue(Binding, "DeviceId"), out var device))
                throw new InvalidDataException();
            using var key = OpenKey();
            var now = DateTimeOffset.UtcNow;
            var command = Verify(ticket, key, device, now.ToUnixTimeSeconds());
            ensureStateDirectory();
            foreach (var old in Directory.EnumerateFiles(stateDirectory, "maintenance-*.used", SearchOption.TopDirectoryOnly))
                if (File.GetLastWriteTimeUtc(old) < now.UtcDateTime.AddHours(-1)) File.Delete(old);
            var marker = Path.Combine(stateDirectory, $"maintenance-{command.Id:N}.used");
            try
            {
                using var receipt = new FileStream(marker, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            }
            catch (IOException) { throw new NativeFailure("maintenance_replay"); }
            if (command.Expires <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
                throw new NativeFailure("maintenance_authorization");
            Audit(command, executor, "started");
            var result = command.Operation switch
            {
                "software_remove" => NativeOperations.ExecuteMaintenanceRemoval(command.Arguments, command.Expires),
                "process_restart" => NativeOperations.ExecuteManagedRestart(command.Arguments, command.Expires),
                _ => NativeOperations.ExecuteMaintenanceService(command.Operation, command.Arguments),
            };
            Audit(command, executor, "completed");
            return new(executor, JsonSerializer.SerializeToElement(result, Protocol), null, null);
        }
        catch (NativeFailure error) { return new(executor, null, error.Code, error.WindowsError); }
        catch (Win32Exception error) { return WindowsFailure(executor, error); }
        catch (InvalidOperationException error) when (error.InnerException is Win32Exception)
        {
            return WindowsFailure(executor, (Win32Exception)error.InnerException!);
        }
        catch (InvalidOperationException) { return new(executor, null, "operation_failed", null); }
        catch (System.ServiceProcess.TimeoutException) { return new(executor, null, "timeout", null); }
        catch (Exception error) when (error is InvalidDataException or UnauthorizedAccessException or
                                      FormatException or JsonException or CryptographicException or IOException)
        {
            return new(executor, null, "maintenance_authorization", null);
        }
    }

    private static void Audit(Command command, string executor, string stage)
    {
        try
        {
            System.Diagnostics.EventLog.WriteEntry("YESDeskAgent",
                $"Maintenance job id={command.Id} operation={command.Operation} stage={stage} operator={command.OperatorSid} executor={executor}");
        }
        catch (Exception error) when (error is Win32Exception or InvalidOperationException or UnauthorizedAccessException) { }
    }

    private static Reply WindowsFailure(string executor, Win32Exception error) =>
        new(executor, null, error.NativeErrorCode == 5 ? "windows_permission" : "operation_failed", error.NativeErrorCode);

    private static async Task SendAsync<T>(Stream stream, T value, CancellationToken stop)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, Protocol);
        if (bytes.Length > MessageLimit) throw new InvalidDataException();
        var length = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(length, bytes.Length);
        await stream.WriteAsync(length, stop);
        await stream.WriteAsync(bytes, stop);
        await stream.FlushAsync(stop);
    }

    private static async Task<T> ReceiveAsync<T>(Stream stream, CancellationToken stop)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, stop);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 1 or > MessageLimit) throw new IOException("Invalid maintenance message length.");
        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, stop);
        return JsonSerializer.Deserialize<T>(payload, Protocol) ?? throw new JsonException();
    }
}
