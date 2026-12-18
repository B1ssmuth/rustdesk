using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
foreach (var role in new[] { "admin", "support", null })
{
    var probe = new NativeJobs.Job(Guid.NewGuid(),Guid.NewGuid(),"nonce","sid","diagnostics",
        JsonSerializer.SerializeToElement(new { category="sessions" }),1,role);
    if (NativeJobs.AllowedOnRds(probe) != (role != null) ||
        NativeJobs.AllowedOnRds(probe with { Operation="session_logoff" }) != (role=="admin") ||
        new[] {"software_install","software_remove","file_list","file_change","file_transfer"}.Any(op =>
            NativeJobs.AllowedOnRds(probe with { Operation=op }))) throw new Exception("RDS scope");
}
var rdsSession = new Wts.Session(15,"S-1-5-21-1-2-3-1001","user",DateTimeOffset.UtcNow,"rdp","active");
if (rdsSession.SessionTarget == (rdsSession with { LogonAt=rdsSession.LogonAt.AddTicks(1) }).SessionTarget ||
    rdsSession.SessionTarget == (rdsSession with { Sid="S-1-5-21-1-2-3-1002" }).SessionTarget)
    throw new Exception("RDS session ID reuse");


if (MonitoringCapabilities.Read(JsonSerializer.SerializeToElement(new
    { software_identity_version = "1", native_windows_version = 2, software_expanded_inventory = 1 })) != default)
    throw new Exception("Unsupported or missing inventory capabilities must remain disabled.");
var advertised = MonitoringCapabilities.Read(JsonSerializer.SerializeToElement(new
    { software_identity_version = 1, native_windows_version = 1, software_expanded_inventory = true,
      software_appx_display = true, software_additional_status = true }));
if (advertised != new MonitoringCapabilities(true, false, true, false, true, true, true))
    throw new Exception("Inventory capability mapping changed.");

if (args is ["--operator-files", string operatorSid])
{
    if (!OperatingSystem.IsWindows() || !NativeOperations.IsOperatorSid(operatorSid))
        throw new ArgumentException("Run the Windows token probe with the operator SID from an authorized test service.");
    var deadline = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 8;
    var job = new NativeJobs.Job(Guid.NewGuid(), Guid.NewGuid(), new string('0', 48), operatorSid,
        "file_list", JsonSerializer.SerializeToElement(new { operator_context = true }), deadline);
    var result = JsonSerializer.SerializeToElement(await NativeOperations.ExecuteOperatorFile(
        new Uri("https://unused.invalid/"), "", job, CancellationToken.None));
    if (result.GetProperty("drives").GetArrayLength() == 0)
        throw new Exception("The personal token could not list any supported local volumes.");
    Console.WriteLine("S4U token matched the operator SID and listed local volumes.");
    return;
}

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
    arguments: JsonSerializer.SerializeToElement(new { service = "invalid/name" })))));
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
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "software_remove",
    arguments: JsonSerializer.SerializeToElement(new { target = new string('a', 64), command = "ignored" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "session_logoff",
    arguments: JsonSerializer.SerializeToElement(new { session = 1, target = new string('a', 64), message = "ignored" })))));
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "print_cancel",
    arguments: JsonSerializer.SerializeToElement(new { target = "not a verified target" })))));
foreach (var value in new[] { "..", "NUL.txt", "COM¹", "one:stream", @"\\host\share",
    @"C:\Windows", @"folder\child", "CLEANU~1", "folder.", " leading", "line\nfeed" })
    if (NativeOperations.ValidManagedFileComponent(value))
        throw new Exception("Invalid managed path component accepted.");
if (!NativeOperations.ValidManagedFileComponent("Отчёт за декабрь.txt"))
    throw new Exception("A valid Unicode filename was rejected.");
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "file_list",
    arguments: JsonSerializer.SerializeToElement(new { path = @"C:\Windows" })))));
if (!NativeOperations.ValidManagedFileAction("rename", "Исходный.txt", "Результат.txt") ||
    NativeOperations.ValidManagedFileAction("delete", "file", "other") ||
    NativeOperations.ValidManagedFileAction("copy", ".yesdesk-test.part", "other") ||
    NativeOperations.ValidManagedFileAction("move", "file", ".."))
    throw new Exception("Managed file operation did not validate the action and names.");
Denied(() => NativeOperations.Execute(Decode(Issue(operation: "file_change",
    arguments: JsonSerializer.SerializeToElement(new { drive = "C", components = Array.Empty<string>(),
        action = "move", name = "file", destination = "other" })))));
if (NativeOperations.BuiltInUninstaller("VLC media player", "VideoLAN")?.Id != "vlc" ||
    NativeOperations.BuiltInUninstaller("VLC media player", "Other publisher") is not null ||
    NativeOperations.BuiltInUninstaller("VLC media player updater", "VideoLAN") is not null)
    throw new Exception("VLC uninstall recipe must match the registered product.");
if (!NativeOperations.IsQuietUninstallArgument("/VERYSILENT") ||
    NativeOperations.IsQuietUninstallArgument("/interactive") ||
    NativeOperations.QuoteInstallerArgument("a b") != "\"a b\"")
    throw new Exception("Registered uninstall argument handling failed.");
if (NativeOperations.TrustedWriterSid("S-1-5-13") || !NativeOperations.TrustedWriterSid("S-1-5-18"))
    throw new Exception("The pilot Terminal Server Users ACE must not become a trusted registration writer.");
Console.WriteLine("VLC recipe and registration writer checks passed.");
if (NativeOperations.ServiceRegistryPath("Example") != @"SYSTEM\CurrentControlSet\Services\Example")
    throw new Exception("Service operations must address the exact component in the SCM registry tree.");
if (!NativeOperations.ValidAppxFullName("Example.App_1.2.3.4_x64__8wekyb3d8bbwe") ||
    NativeOperations.ValidAppxFullName("Example.App_1.2.3.4_x64__8wekyb3d8bbwe'") ||
    NativeOperations.ValidAppxFullName(@"Example\App_1.2.3.4_x64__8wekyb3d8bbwe"))
    throw new Exception("The packaged application identity must be canonical.");
Console.WriteLine("SCM target and packaged application identity checks passed.");
foreach (var protectedName in new[] { "Windows", "AppData", ".SSH", ".env.production", "private.PFX", "NTUSER.DAT.LOG1" })
    if (!NativeOperations.ProtectedManagedFileComponent(protectedName))
        throw new Exception("Protected entry accepted by the file policy.");
foreach (var ordinary in new[] { ".project-notes.txt", "Program Files", "Program Files (x86)", "ProgramData" })
    if (NativeOperations.ProtectedManagedFileComponent(ordinary))
        throw new Exception("An ordinary file or traversable container was blocked.");
try
{
    await NativeOperations.ExecuteOperatorFile(new Uri("https://unused.invalid/"), token,
        Decode(Issue(operation: "file_list")), CancellationToken.None);
    throw new Exception("A legacy SYSTEM-context file job was accepted.");
}
catch (NativeFailure failure) when (failure.Code == "file_identity") { }
Console.WriteLine("Personal file context and protected-path boundaries passed.");
Console.WriteLine("18 managed-file path and dispatch checks passed.");
static void RefusedProbe(Action operation)
{
    try { operation(); }
    catch (NativeFailure failure) when (failure.Code == "network_scope") { return; }
    throw new Exception("Probe escaped its approved network scope");
}
RefusedProbe(() => NativeOperations.Execute(Decode(Issue(operation: "network_ping",
    arguments: JsonSerializer.SerializeToElement(new { target = "192.0.2.19", scope = "10.10.0.0/16" })))));
RefusedProbe(() => NativeOperations.Execute(Decode(Issue(operation: "network_dns",
    arguments: JsonSerializer.SerializeToElement(new { target = "badcorp.test", scope = "corp.test" })))));
var fixtureExe = Path.Combine("apps", "example.exe");
if (!NativeOperations.BareCommand("example.exe", fixtureExe) ||
    !NativeOperations.BareCommand("\"" + fixtureExe + "\"", fixtureExe) ||
    NativeOperations.BareCommand("example.exe --install", fixtureExe))
    throw new Exception("Restart must recover a bare executable without guessing arguments.");
Console.WriteLine("23 native agent protocol and operation-boundary checks passed.");


if (NativeOperations.ProcessField<uint?>(() => throw new Win32Exception(5)) != null ||
    NativeOperations.ProcessField<string>(() => throw new InvalidOperationException()) != null ||
    NativeOperations.ProcessField<ulong?>(() => throw new FormatException()) != null ||
    NativeOperations.ProcessField<uint?>(() => 42) != 42)
    throw new Exception("Inaccessible fields must not affect other process data");
Console.WriteLine("Partial process fields passed.");

var decorated = """
    [
      {"name":"Fixture","version":"1","publisher":"Vendor","architecture":"X64","sid":"S-1-5-21-12-34-56-1001 [CORP\\pilot]","package":"Fixture_1.2.3.4_x64__8wekyb3d8bbwe"},
      {"name":"Fixture","version":"1","publisher":"Vendor","architecture":"X64","sid":"S-1-5-21-12-34-56-1001","package":"Fixture_1.2.3.4_x64__8wekyb3d8bbwe"}
    ]
    """;
var inventory = Monitoring.ParsePackagedApplications(decorated);
if (inventory.Length != 1 || inventory[0].UserSid != "S-1-5-21-12-34-56-1001" ||
    Monitoring.PackageOwnerSid("prefix S-1-5-21-12-34-56-1001") is not null ||
    Monitoring.ParsePackagedApplications("[]").Length != 0)
    throw new Exception("AppX registration identities or empty result were not preserved.");
try
{
    Monitoring.ParsePackagedApplications(decorated.Replace("1001", "100X"));
    throw new Exception("A malformed AppX user registration was accepted as an empty inventory.");
}
catch (JsonException) { }
var powershell = Environment.GetEnvironmentVariable("YESDESK_TEST_POWERSHELL");
if (powershell is null && OperatingSystem.IsWindows())
    powershell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
if (powershell is not null)
{
    const string fixture = """
        $ErrorActionPreference = 'Stop'
        class AppxUserSecurityId {
          [string] $Sid
          [string] $Username
        }
        $local = [AppxUserSecurityId]::new()
        $local.Sid = 'S-1-5-21-66-77-88-1004'
        $local.Username = 'WORKSTATION\qqq'
        $domain = [AppxUserSecurityId]::new()
        $domain.Sid = 'S-1-5-21-12-34-56-1001'
        $domain.Username = 'CORP\pilot'
        if ([string]$local -eq $local.Sid) { throw 'Fixture must reproduce non-SID string conversion.' }
        $invalid = [AppxUserSecurityId]::new()
        $invalid.Sid = 'invalid'
        $invalid.Username = $local.Sid
        if ((Get-AppxOwnerSid $invalid) -ne 'invalid') { throw 'Username must not be used as a SID.' }
        $owners = @($local, $domain, 'S-1-5-21-12-34-56-1001 [CORP\pilot]')
        if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
          $identity = [System.Security.Principal.SecurityIdentifier]::new($domain.Sid)
          if ((Get-AppxOwnerSid $identity) -ne $domain.Sid) { throw 'SecurityIdentifier.Value failed.' }
          $owners += $identity
        }
        $rows = @($owners | ForEach-Object {
          [pscustomobject]@{
            sid = Get-AppxOwnerSid $_
            name = 'Fixture'
            package = 'Fixture_1.2.3.4_x64__8wekyb3d8bbwe'
          }
        })
        ConvertTo-Json -InputObject $rows -Compress
        """;

    var start = new System.Diagnostics.ProcessStartInfo(powershell)
    {
        UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true,
    };
    foreach (var argument in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand",
        Convert.ToBase64String(Encoding.Unicode.GetBytes(Monitoring.AppxOwnerFunction + "\n" + fixture)) })
        start.ArgumentList.Add(argument);
    using var shell = System.Diagnostics.Process.Start(start)!;
    var stdout = shell.StandardOutput.ReadToEndAsync();
    var stderr = shell.StandardError.ReadToEndAsync();
    if (!shell.WaitForExit(20_000))
    {
        shell.Kill();
        throw new Exception("AppX owner object test timed out.");
    }
    if (shell.ExitCode != 0) throw new Exception(await stderr);
    var owners = Monitoring.ParsePackagedApplications((await stdout).TrimStart('\uFEFF'));
    if (!owners.Select(entry => entry.UserSid).Order().SequenceEqual(
            new[] { "S-1-5-21-12-34-56-1001", "S-1-5-21-66-77-88-1004" }))
        throw new Exception("AppX owner objects must retain distinct local and domain registrations.");
    Console.WriteLine("PowerShell AppX Sid/Username owner object and string cases passed.");
}
else
{
    Console.WriteLine("AppX PowerShell fixture skipped (set YESDESK_TEST_POWERSHELL on non-Windows hosts).");
}
if (NativeOperations.ManagedSourceAccess("delete", false, true, false) != 0x10080 ||
    NativeOperations.ManagedSourceAccess("copy", false, false, false) != 0x81 ||
    NativeOperations.ManagedSourceAccess("move", false, true, false) != 0x10080 ||
    NativeOperations.ManagedSourceAccess("move", false, true, true) != 0x10081)
    throw new Exception("File operations requested excess or insufficient access.");
using var maintenanceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var maintenanceDevice = Guid.NewGuid();
var maintenanceTime = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
MaintenanceService.Ticket SignMaintenance(string operation, long expires, Guid deviceId)
{
    var json = JsonSerializer.SerializeToUtf8Bytes(new
    {
        id = Guid.NewGuid(), device_id = deviceId, operator_sid = "S-1-5-21-12-34-56-1001",
        operation, arguments = new { service = "Fixture" }, expires,
    });
    return new(Convert.ToBase64String(json), Convert.ToBase64String(
        maintenanceKey.SignData(json, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)));
}
var maintenanceTicket = SignMaintenance("service_start", maintenanceTime + 8, maintenanceDevice);
_ = MaintenanceService.Verify(maintenanceTicket, maintenanceKey, maintenanceDevice, maintenanceTime);
foreach (var invalid in new[]
{
    SignMaintenance("arbitrary", maintenanceTime + 8, maintenanceDevice),
    SignMaintenance("service_start", maintenanceTime, maintenanceDevice),
    SignMaintenance("service_start", maintenanceTime + 8, Guid.NewGuid()),
    maintenanceTicket with { Payload = Convert.ToBase64String("{}"u8) },
})
{
    try
    {
        MaintenanceService.Verify(invalid, maintenanceKey, maintenanceDevice, maintenanceTime);
        throw new Exception("An unapproved maintenance ticket passed.");
    }
    catch (InvalidDataException) { }
}
Console.WriteLine("AppX ownership, least file rights and maintenance ticket regressions passed.");

static byte[] InnoLogFixture(ushort type, uint checksum)
{
    using var data = new MemoryStream();
    using var writer = new BinaryWriter(data);
    writer.Write(System.Text.Encoding.ASCII.GetBytes("Inno Setup Uninstall Log (b)"));
    data.Position = 320;
    writer.Write(1055);
    writer.Write(1);
    writer.Write(471);
    data.Position = 444;
    writer.Write(0x2b2b53a5u);
    writer.Write(11u);
    writer.Write(~11u);
    writer.Write(checksum);
    writer.Write(type);
    writer.Write(0u);
    writer.Write(1u);
    writer.Write((byte)255);
    return data.ToArray();
}

var reviewedLog = InnoLogFixture(0x81, 0xcd8a9d8eu);
if (!NativeOperations.SafeInnoLog(new MemoryStream(reviewedLog)) ||
    NativeOperations.SafeInnoLog(new MemoryStream(InnoLogFixture(0x80, 0x0c04424eu))) ||
    NativeOperations.SafeInnoLog(new MemoryStream(InnoLogFixture(0x20, 0xfd79f806u))) ||
    NativeOperations.SafeInnoLog(new MemoryStream(reviewedLog[..^1])))
    throw new Exception("Inno uninstall log boundaries failed.");

const string verifiedArguments = "29420f3d58894ffa450d06278757e132ac015f143e6ec484f891ad3d1016dc12";
if (!NativeOperations.MatchesRestartArguments(["--view", "today"], verifiedArguments) ||
    NativeOperations.MatchesRestartArguments(["--view", "tomorrow"], verifiedArguments) ||
    NativeOperations.MatchesRestartArguments([""], null) ||
    !NativeOperations.MatchesRestartArguments([], null))
    throw new Exception("Managed restart accepted unexpected launch arguments.");
Console.WriteLine("Inno uninstall records and managed restart argument fingerprints passed.");
