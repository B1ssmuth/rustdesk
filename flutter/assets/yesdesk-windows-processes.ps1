param([string] $Json)
$ErrorActionPreference = 'Stop'
$request = ConvertFrom-Json -InputObject $Json

function Test-ProtectedProcess([int] $ProcessId, [int] $SessionId, [string] $Path) {
    if ($ProcessId -le 4 -or $SessionId -le 0 -or !$Path) { return $true }
    $windowsPath = [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\') + '\'
    return $Path.StartsWith($windowsPath, [StringComparison]::OrdinalIgnoreCase) -or
        $Path -match '(?i)yes[\s_-]*(?:desk|itech)|rustdesk|hbbclient'
}

if ($request.operation -ceq 'process_stop') {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class YesDeskProcess {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool IsProcessCritical(SafeProcessHandle process,
        [MarshalAs(UnmanagedType.Bool)] out bool critical);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool TerminateProcess(SafeProcessHandle process, uint exitCode);
}
'@
    $process = [Diagnostics.Process]::GetProcessById([int] $request.pid)
    try {
        # Keep one handle open for identity verification and termination.
        $handle = $process.SafeHandle
        if ($process.HasExited -or
            $process.StartTime.ToUniversalTime().ToString('yyyyMMddHHmmssffffff') -cne [string] $request.started) {
            throw 'The selected process has exited or changed. Refresh the list.'
        }
        if (Test-ProtectedProcess $process.Id $process.SessionId $process.MainModule.FileName) {
            throw 'Windows or YES Desk process is protected.'
        }
        $critical = $true
        if (![YesDeskProcess]::IsProcessCritical($handle, [ref] $critical) -or $critical) {
            throw 'Critical process or protection status unavailable.'
        }
        if (![YesDeskProcess]::TerminateProcess($handle, 1)) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
        if (!$process.WaitForExit(3000)) { throw 'Windows has not confirmed process exit.' }
        ConvertTo-Json -InputObject @{ stopped = $true } -Compress
    } finally { $process.Dispose() }
    return
}

if ($request.operation -cne 'process_list') { throw 'Unsupported process operation.' }
$cpu = @{}
Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | ForEach-Object {
    $cpu[[int] $_.IDProcess] = [math]::Round($_.PercentProcessorTime / [Environment]::ProcessorCount, 1)
}
$rows = @(
    foreach ($entry in Get-CimInstance Win32_Process) {
        $processId = [int] $entry.ProcessId
        $owner = $null
        try {
            $identity = Invoke-CimMethod -InputObject $entry -MethodName GetOwner
            if ($identity.ReturnValue -eq 0) { $owner = "$($identity.Domain)\$($identity.User)" }
        } catch { }
        $started = $null
        if ($entry.CreationDate -and
            !(Test-ProtectedProcess $processId $entry.SessionId $entry.ExecutablePath)) {
            $started = $entry.CreationDate.ToUniversalTime().ToString('yyyyMMddHHmmssffffff')
        }
        @{
            pid = $processId
            name = $entry.Name
            path = $entry.ExecutablePath
            user = $owner
            cpu = $cpu[$processId]
            ram = [long] $entry.WorkingSetSize
            started = $started
        }
    }
)
ConvertTo-Json -InputObject @{ rows = $rows } -Depth 3 -Compress
