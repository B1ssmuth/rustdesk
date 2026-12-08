using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;

internal static class InstallerEvents
{
    internal sealed record Entry(long RecordId, DateTimeOffset ObservedAt, string Kind,
        string? PackagePath = null, string? ProductName = null, string? ProductVersion = null,
        string? Publisher = null, int? Result = null);

    internal sealed record Cursor(long RecordId, DateTimeOffset Time);

    internal static (IReadOnlyList<Entry> Entries, Cursor? Last) Collect(Cursor? previous)
    {
        const string events = "Provider[@Name='MsiInstaller'] and (EventID=1040 or EventID=1033 or EventID=1034)";
        var timeFilter = "TimeCreated[timediff(@SystemTime) <= 14400000]";
        if (previous is not null)
        {
            var time = previous.Time.UtcDateTime.ToString("o", CultureInfo.InvariantCulture);
            timeFilter += $" and (TimeCreated[@SystemTime > '{time}'] or " +
                $"(TimeCreated[@SystemTime = '{time}'] and EventRecordID > {previous.RecordId}))";
        }
        var query = $"*[System[{events} and {timeFilter}]]";
        var last = previous;
        var entries = new List<Entry>();
        try
        {
            using var reader = new EventLogReader(new EventLogQuery("Application", PathType.LogName, query));
            var budget = Stopwatch.StartNew();
            for (var index = 0; index < 256 && entries.Count < 96 && budget.ElapsedMilliseconds < 1200; index++)
            {
                using var record = reader.ReadEvent(TimeSpan.FromMilliseconds(100));
                if (record is null) break;
                if (record.RecordId is not long id || record.TimeCreated is not DateTime time) continue;
                var observed = new DateTimeOffset(time);
                if (last is null || observed > last.Time || (observed == last.Time && id > last.RecordId))
                    last = new Cursor(id, observed);
                var fields = record.Properties;
                if (record.Id == 1040 && fields.Count > 0)
                {
                    var path = Value(fields[0], 1024);
                    if (path is not null && path.StartsWith(@"\\", StringComparison.Ordinal) &&
                        path.EndsWith(".msi", StringComparison.OrdinalIgnoreCase))
                        entries.Add(new Entry(id, observed, "start", PackagePath: path));
                }
                else if (record.Id is 1033 or 1034 && fields.Count >= 5 &&
                    int.TryParse(Value(fields[3], 16), NumberStyles.None, CultureInfo.InvariantCulture, out var result) &&
                    result >= 0)
                {
                    var name = Value(fields[0], 256);
                    var version = Value(fields[1], 64);
                    var publisher = Value(fields[4], 256);
                    if (name is not null && version is not null && publisher is not null)
                        entries.Add(new Entry(id, observed, record.Id == 1033 ? "install" : "remove",
                            ProductName: name, ProductVersion: version, Publisher: publisher, Result: result));
                }
            }
        }
        catch (Exception error) when (error is EventLogException or UnauthorizedAccessException or TimeoutException)
        {
            // Keep the regular monitoring report available if Windows event access is unavailable.
        }
        return (entries, last);
    }

    private static string? Value(EventProperty field, int limit)
    {
        var value = Convert.ToString(field.Value, CultureInfo.InvariantCulture)?.Trim();
        return value is { Length: > 0 } && value.Length <= limit ? value : null;
    }
}
