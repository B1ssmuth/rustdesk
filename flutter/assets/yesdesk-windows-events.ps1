param([string] $Json)
$ErrorActionPreference = 'Stop'
$request = ConvertFrom-Json -InputObject $Json
$channel = switch -CaseSensitive ($request.operation) {
    events_system { 'System' }
    events_application { 'Application' }
    events_security { 'Security' }
    default { throw 'Unsupported event log.' }
}
$conditions = @()
if ($request.record) {
    $conditions += 'EventRecordID = ' + [long] $request.record
} else {
    if ($request.before) { $conditions += 'EventRecordID < ' + [long] $request.before }
    if ($null -ne $request.level) { $conditions += 'Level = ' + [int] $request.level }
    if ($null -ne $request.eventId) { $conditions += 'EventID = ' + [int] $request.eventId }
    if ($request.source) {
        $source = [string] $request.source
        if ($source.Length -gt 256 -or $source -match '[\x00-\x1f]' -or
            ($source.Contains("'") -and $source.Contains('"'))) { throw 'Invalid provider name.' }
        $quote = if ($source.Contains("'")) { '"' } else { "'" }
        $conditions += "Provider[@Name=$quote$source$quote]"
    }
    foreach ($pair in @(@{Key='since'; Compare='>='}, @{Key='until'; Compare='<'})) {
        if ($request.($pair.Key)) {
            $utc = ([datetimeoffset]::Parse($request.($pair.Key))).UtcDateTime.ToString('o')
            $conditions += "TimeCreated[@SystemTime $($pair.Compare) '$utc']"
        }
    }
}
$xpath = if ($conditions.Count) { '*[System[' + ($conditions -join ' and ') + ']]' } else { '*' }
$limit = if ($request.record) { 1 } else { 51 }
$events = @()
try {
    $events = @(Get-WinEvent -LogName $channel -FilterXPath $xpath -MaxEvents $limit)
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
}
$rows = @(
    foreach ($event in ($events | Select-Object -First 50)) {
        try {
            $row = @{
                record = [string] $event.RecordId
                time = $event.TimeCreated.ToUniversalTime().ToString('o')
                level = $event.Level
                source = $event.ProviderName
                eventId = $event.Id
            }
            if ($request.record) {
                try { $message = $event.FormatDescription() } catch { $message = $null }
                $row.message = $message
                $row.xml = $event.ToXml()
            }
            $row
        } finally {
            $event.Dispose()
        }
    }
)
if ($events.Count -eq 51) { $events[50].Dispose() }
ConvertTo-Json -InputObject @{ rows = $rows; more = ($events.Count -eq 51) } -Depth 4 -Compress
