[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Executable,
    [Parameter(Mandatory = $true)][ValidatePattern('^VM-[A-Za-z0-9-]{1,48}$')][string]$Endpoint,
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9_. /-]{1,128}$')][string]$Channel,
    [Parameter(Mandatory = $true)][string]$QueuePath,
    [Parameter(Mandatory = $true)][switch]$ConfirmDedicatedSnapshotVm,
    [ValidateRange(1, 3600)][int]$CaptureSeconds = 30,
    [ValidateRange(1, 100)][int]$Rounds = 3,
    [string]$ResultsPath = ".\windows-vm-measurements.json"
)

# Native VM-only harness. It reads the requested Event Log channel through the
# application, but deliberately never copies raw records/bookmark XML to results.
$ErrorActionPreference = "Stop"
if (-not $ConfirmDedicatedSnapshotVm -or [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "Este ensaio só pode ser executado numa VM Windows dedicada."
}
if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) {
    throw "Executável não encontrado."
}
$binary = (Resolve-Path -LiteralPath $Executable).ProviderPath
$queue = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($QueuePath)
$results = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ResultsPath)
if ($queue -eq $binary -or $results -eq $binary -or $queue -eq $results -or $queue -match '\\$|"' -or
    (Test-Path -LiteralPath $queue -PathType Container) -or (Test-Path -LiteralPath $results)) {
    throw "Indica caminhos dedicados e distintos para o ficheiro de fila e para um relatório novo."
}

$measurements = [System.Collections.Generic.List[object]]::new()
$previousBookmark = $null
$previousEvents = $null
for ($round = 1; $round -le $Rounds; $round++) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $binary
    $info.Arguments = 'queue-capture-resume "{0}" "{1}" {2} "{3}"' -f $Endpoint, $Channel, $CaptureSeconds, $queue
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $start = [DateTimeOffset]::UtcNow
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $process = [Diagnostics.Process]::Start($info)
    $cpu = $null
    $peakWorkingSet = $null
    $timedOut = $false
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        while (-not $process.WaitForExit(250)) {
            try {
                $process.Refresh()
                $cpu = $process.TotalProcessorTime.TotalMilliseconds
                $peakWorkingSet = $process.PeakWorkingSet64
            } catch [InvalidOperationException] {} # O processo pode ter terminado entre consultas.
            if ($timer.Elapsed.TotalSeconds -gt ($CaptureSeconds + 15) -and -not $process.HasExited) {
                $timedOut = $true
                try { $process.Kill() } catch [InvalidOperationException] {}
                break
            }
        }
        $process.WaitForExit()
        $exitCode = $process.ExitCode
        $status = $null
        if ($exitCode -eq 0 -and -not $timedOut) {
            try { $status = $stdout.GetAwaiter().GetResult() | ConvertFrom-Json } catch {}
        }
        $null = $stderr.GetAwaiter().GetResult()
    } finally {
        $process.Dispose()
    }
    $timer.Stop()

    $valid = $null -ne $status -and $null -ne $status.events -and $status.windows_channel -eq $Channel
    $bookmarkDelta = $null
    $eventsDelta = $null
    if ($valid -and $null -ne $previousBookmark -and $null -ne $status.bookmark_record_id) {
        $bookmarkDelta = [decimal]$status.bookmark_record_id - [decimal]$previousBookmark
    }
    if ($valid -and $null -ne $previousEvents) {
        $eventsDelta = $status.events - $previousEvents
    }
    $continuityError = ($null -ne $previousBookmark -and $null -eq $status.bookmark_record_id) -or
        ($null -ne $bookmarkDelta -and $bookmarkDelta -lt 0) -or
        ($null -ne $eventsDelta -and $eventsDelta -lt 0)
    $measurements.Add([ordered]@{
        round = $round
        started_utc = $start.ToString("o")
        requested_capture_seconds = $CaptureSeconds
        elapsed_ms = $timer.ElapsedMilliseconds
        exit_code = $exitCode
        timed_out = $timedOut
        queue_status_valid = $valid
        queued_events = if ($valid) { $status.events } else { $null }
        queued_events_delta = $eventsDelta
        bookmark_present = $valid -and $null -ne $status.bookmark_record_id
        bookmark_progressed = if ($null -ne $bookmarkDelta) { $bookmarkDelta -gt 0 } else { $null }
        continuity_error = $continuityError
        cpu_ms_last_sample = $cpu
        peak_working_set_bytes_last_sample = $peakWorkingSet
    })
    if (-not $valid -or $continuityError) {
        break
    }
    $previousEvents = $status.events
    $previousBookmark = $status.bookmark_record_id
}

$report = [ordered]@{
    test_kind = "native-windows-vm"
    endpoint_label = $Endpoint
    channel = $Channel
    rounds = $measurements
    generated_utc = [DateTimeOffset]::UtcNow.ToString("o")
}
$json = ConvertTo-Json -InputObject $report -Depth 8
$file = [IO.File]::Open($results, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
try {
    $writer = [IO.StreamWriter]::new($file)
    try { $writer.WriteLine($json) } finally { $writer.Dispose() }
} finally {
    $file.Dispose()
}
if ($measurements.Count -lt $Rounds -or -not $valid -or $continuityError) {
    throw "Uma captura falhou; consultar código de saída e repetir apenas após análise."
}
Write-Output "Medições agregadas guardadas em $ResultsPath"
