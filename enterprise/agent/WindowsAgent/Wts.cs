using Microsoft.Win32.SafeHandles;
using System.Runtime.InteropServices;
using System.Security.Principal;

static class Wts
{
    internal sealed record Session(int SessionId, string Sid, string Username,
        DateTimeOffset LogonAt, string Transport, string State)
    {
        public string SessionTarget => NativeOperations.SessionTarget(this);
        public DateTimeOffset? LastInputAt { get; init; }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Entry { public int Id; public IntPtr Name; public int State; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Info
    {
        public int State, Id, IncomingBytes, OutgoingBytes, IncomingFrames, OutgoingFrames;
        public int IncomingCompressedBytes, OutgoingCompressedBytes;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string Station;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 17)] public string Domain;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string Username;
        public long ConnectTime, DisconnectTime, LastInputTime, LogonTime, CurrentTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ExtendedLevel1
    {
        public int Id, State, Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 33)] public string Station;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)] public string Username;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 18)] public string Domain;
        public long LogonTime, ConnectTime, DisconnectTime, LastInputTime, CurrentTime;
        public uint IncomingBytes, OutgoingBytes, IncomingFrames, OutgoingFrames;
        public uint IncomingCompressedBytes, OutgoingCompressedBytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedInfo { public uint Level; public ExtendedLevel1 Data; }

    private static bool? IsLocked(int session)
    {
        const int WtsSessionInfoEx = 25;
        if (!Query(IntPtr.Zero, session, WtsSessionInfoEx, out var buffer, out var size)) return null;
        try
        {
            if (size < Marshal.SizeOf<ExtendedInfo>()) return null;
            var info = Marshal.PtrToStructure<ExtendedInfo>(buffer);
            if (info.Level != 1 || info.Data.Id != session) return null;
            return info.Data.Flags switch { 0 => true, 1 => false, _ => null };
        }
        finally { WTSFreeMemory(buffer); }
    }

    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", SetLastError = true)]
    private static extern bool Enumerate(IntPtr server, uint reserved, uint version, out IntPtr buffer, out int count);
    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true)]
    private static extern bool Query(IntPtr server, int session, int infoClass, out IntPtr buffer, out int size);
    [DllImport("wtsapi32.dll", SetLastError = true)]
    internal static extern bool WTSQueryUserToken(uint sessionId, out SafeAccessTokenHandle token);
    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr buffer);

    internal static IReadOnlyList<Session>? Snapshot(int? sessionId = null)
    {
        // Never interpret a failed single-session query as a confirmed logoff.
        var sessions = Snapshot(out var partial, sessionId);
        return partial && sessionId.HasValue ? null : sessions;
    }

    internal static IReadOnlyList<Session>? Snapshot(out bool partial, int? sessionId = null)
    {
        partial = false;
        if (!Enumerate(IntPtr.Zero, 0, 1, out var buffer, out var count)) return null;
        try
        {
            var sessions = new List<Session>();
            for (var i = 0; i < count; i++)
            {
                var entry = Marshal.PtrToStructure<Entry>(buffer + i * Marshal.SizeOf<Entry>());
                if (entry.Id == 0 || (sessionId.HasValue && entry.Id != sessionId.Value) ||
                    entry.State is 6 or 7 or 8 or 9) continue;
                if (!Query(IntPtr.Zero, entry.Id, 24, out var data, out var size)) { partial = true; continue; }
                Info info;
                try
                {
                    if (size < Marshal.SizeOf<Info>()) { partial = true; continue; }
                    info = Marshal.PtrToStructure<Info>(data);
                }
                finally { WTSFreeMemory(data); }
                if (info.Id != entry.Id) { partial = true; continue; }
                if (string.IsNullOrWhiteSpace(info.Username) && info.LogonTime == 0) continue;
                if (info.LogonTime <= 0 || info.LogonTime > DateTime.MaxValue.ToFileTimeUtc() ||
                    string.IsNullOrWhiteSpace(info.Username)) { partial = true; continue; }
                if (!WTSQueryUserToken((uint)entry.Id, out var token))
                {
                    token?.Dispose();
                    partial = true;
                    continue;
                }
                try
                {
                    using (token)
                    using (var user = new WindowsIdentity(token.DangerousGetHandle()))
                    {
                        if (user.User is not { } sid) { partial = true; continue; }
                        var transport = "unknown";
                        if (Query(IntPtr.Zero, entry.Id, 16, out var protocol, out var bytes))
                        {
                            try
                            {
                                if (bytes >= 2)
                                    transport = Marshal.ReadInt16(protocol) switch { 0 => "console", 2 => "rdp", _ => "unknown" };
                            }
                            finally { WTSFreeMemory(protocol); }
                        }
                        var name = string.IsNullOrWhiteSpace(info.Domain)
                            ? info.Username : $@"{info.Domain}\{info.Username}";
                        var state = info.State switch
                        {
                            0 => IsLocked(entry.Id) switch { true => "locked", false => "active", _ => "other" },
                            1 => "connected",
                            4 => "disconnected",
                            _ => "other"
                        };
                        sessions.Add(new(entry.Id, sid.Value, name,
                            DateTimeOffset.FromFileTime(info.LogonTime).ToUniversalTime(), transport, state)
                        {
                            LastInputAt = info.LastInputTime >= info.LogonTime && info.LastInputTime <= DateTime.MaxValue.ToFileTimeUtc()
                                ? DateTimeOffset.FromFileTime(info.LastInputTime).ToUniversalTime() : null,
                        });
                    }
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or
                    UnauthorizedAccessException or ArgumentException or System.ComponentModel.Win32Exception)
                {
                    partial = true;
                }
            }
            if (sessions.Count > 128) partial = true;
            return sessions.Take(128).ToArray();
        }
        finally { WTSFreeMemory(buffer); }
    }
}
