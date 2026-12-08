using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

const string token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const long now = 1730000000;
var device = Guid.NewGuid();
var nonce = new string('b', 48);
var id = Guid.NewGuid();

(string Payload, string Mac) Issue(long expires = now + 8, string operation = "process_list",
    JsonElement arguments = default, string sid = "S-1-5-21-1-2-3-4")
{
    var body = JsonSerializer.SerializeToUtf8Bytes(new
    {
        id, device_id = device, nonce, operator_sid = sid, operation,
        arguments = arguments.ValueKind == JsonValueKind.Undefined ? JsonSerializer.SerializeToElement(new { }) : arguments,
        expires,
    });
    var raw = "YES Desk native job v1\n"u8.ToArray().Concat(body).ToArray();
    return (Convert.ToBase64String(body), Convert.ToHexString(HMACSHA256.HashData(Encoding.ASCII.GetBytes(token), raw)));
}

static void Denied(Action operation)
{
    try { operation(); }
    catch (InvalidDataException) { return; }
    throw new Exception("Invalid dispatch or invalid operation accepted.");
}

NativeJobs.Job Decode((string Payload, string Mac) envelope) =>
    NativeJobs.Verify(envelope.Payload, envelope.Mac, token, device, nonce, now);

var good = Issue();
if (Decode(good).Id != id) throw new Exception("Valid dispatch was not accepted.");
Denied(() => NativeJobs.Verify(good.Payload, good.Mac, token, Guid.NewGuid(), nonce, now));
Denied(() => NativeJobs.Verify(good.Payload, good.Mac, token, device, new string('c', 48), now));
Denied(() => NativeJobs.Verify(good.Payload, new string('0', 64), token, device, nonce, now));
Denied(() => NativeJobs.Verify(Issue(operation: "process_stop").Payload, good.Mac, token, device, nonce, now));
Denied(() => Decode(Issue(expires: now)));
Denied(() => Decode(Issue(expires: now + 16)));
Denied(() => Decode(Issue(sid: "local-admin")));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "shell"))));
Denied(() => NativeOperations.Execute(Decode(Issue(
    arguments: JsonSerializer.SerializeToElement(new { command = "ignored" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "process_stop",
    arguments: JsonSerializer.SerializeToElement(new { pid = 4, started = "20260101000000000000" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "service_stop",
    arguments: JsonSerializer.SerializeToElement(new { service = "invalid' name" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "process_restart",
    arguments: JsonSerializer.SerializeToElement(new { pid = 4, started = "20260101000000000000" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "process_restart",
    arguments: JsonSerializer.SerializeToElement(new { pid = 42, started = "20260101000000000000",
        executable = "must never be accepted" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "power_shutdown",
    arguments: JsonSerializer.SerializeToElement(new { seconds = 301 })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "diagnostics",
    arguments: JsonSerializer.SerializeToElement(new { category = "network", query = "unexpected" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "diagnostics",
    arguments: JsonSerializer.SerializeToElement(new { category = "unknown" })))));
Console.WriteLine("17 native agent protocol and operation-boundary checks passed.");


if (NativeOperations.ProcessField<uint?>(() => throw new Win32Exception(5)) != null ||
    NativeOperations.ProcessField<string>(() => throw new InvalidOperationException()) != null ||
    NativeOperations.ProcessField<ulong?>(() => throw new FormatException()) != null ||
    NativeOperations.ProcessField<uint?>(() => 42) != 42)
    throw new Exception("Inaccessible fields must not affect other process data");
Console.WriteLine("Partial process fields passed.");
