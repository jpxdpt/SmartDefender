[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Executable,
    [Parameter(Mandatory = $true)][ValidateSet("copy", "mixed", "normal")][string]$Scenario,
    [Parameter(Mandatory = $true)][string]$NewTestDirectory,
    [Parameter(Mandatory = $true)][switch]$ConfirmDedicatedSnapshotVm
)

$ErrorActionPreference = "Stop"
if (-not $ConfirmDedicatedSnapshotVm -or [Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "Executar apenas numa VM Windows dedicada com snapshot."
}
$binary = (Resolve-Path -LiteralPath $Executable).ProviderPath
$root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NewTestDirectory)
if ($root.Contains('"')) { throw "Caminho de ensaio inválido." }
if (Test-Path -LiteralPath $root) { throw "A pasta de ensaio tem de ser nova." }
$null = New-Item -ItemType Directory -Path $root
$watched = (New-Item -ItemType Directory -Path (Join-Path $root "watched")).FullName
$seed = Join-Path $root "seed.txt"
$events = Join-Path $root "events.jsonl"
$captureLog = Join-Path $root "capture.stderr"
[IO.File]::WriteAllText($seed, "Dados fictícios para validação.")

$capture = Start-Process -FilePath $binary -ArgumentList ('capture-files-context VM-TEST "{0}" 24' -f $watched) `
    -RedirectStandardOutput $events -RedirectStandardError $captureLog -PassThru -NoNewWindow
try {
    $startup = [Diagnostics.Stopwatch]::StartNew()
    do {
        if ($capture.HasExited) { throw "A captura terminou antes de indicar prontidão; consultar o log local." }
        Start-Sleep -Milliseconds 100
        $ready = Select-String -LiteralPath $captureLog -SimpleMatch "ativa (sem" -Quiet
    } until ($ready -or $startup.Elapsed.TotalSeconds -ge 5)
    if (-not $ready) { throw "O watcher não assinalou prontidão." }

    $firstAction = [DateTimeOffset]::UtcNow
    switch ($Scenario) {
        "copy" {
            foreach ($index in 1..8) {
                Copy-Item -LiteralPath $seed -Destination (Join-Path $watched "copy-$index.txt")
            }
        }
        "mixed" {
            foreach ($index in 1..3) {
                $original = Join-Path $watched "draft-$index.txt"
                $renamed = Join-Path $watched "renamed-$index.txt"
                [IO.File]::WriteAllText($original, "Rascunho fictício.")
                [IO.File]::AppendAllText($original, " Atualizado.")
                [IO.File]::Move($original, $renamed)
                [IO.File]::Delete($renamed)
            }
        }
        "normal" {
            $note = Join-Path $watched "note.txt"
            [IO.File]::WriteAllText($note, "Nota fictícia.")
            Start-Sleep -Seconds 11
            [IO.File]::AppendAllText($note, " Atualizada.")
        }
    }

    $cpuMs = $null
    $peakWorkingSet = $null
    $finish = [Diagnostics.Stopwatch]::StartNew()
    while (-not $capture.WaitForExit(250)) {
        try {
            $capture.Refresh()
            $cpuMs = $capture.TotalProcessorTime.TotalMilliseconds
            $peakWorkingSet = $capture.PeakWorkingSet64
        } catch [InvalidOperationException] {}
        if ($finish.Elapsed.TotalSeconds -ge 30) { throw "Timeout da captura; consultar o log local." }
    }
    if ($capture.ExitCode -ne 0) { throw "A captura falhou; consultar o log local." }
} finally {
    try { if (-not $capture.HasExited) { $capture.Kill() } } catch [InvalidOperationException] {}
    $capture.Dispose()
}

$lines = [IO.File]::ReadAllLines($events)
if ($lines.Count -eq 0) { throw "Sem notificações: ensaio inconclusivo." }
$projection = Join-Path $root "legacy-projection.jsonl"
# O replay de contagem usa as mesmas notificações, não o watcher legado.
$projected = $lines -replace '"event_type":"filesystem\.(created|modified|renamed|removed)"', '"event_type":"filesystem.change"'
[IO.File]::WriteAllLines($projection, $projected, [Text.UTF8Encoding]::new($false))

function Measure-Replay($Rules, $InputPath, $Name) {
    $rulesPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..\examples\$Rules")).ProviderPath
    $output = Join-Path $root "$Name-alerts.jsonl"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $replay = Start-Process -FilePath $binary -ArgumentList ('replay "{0}" "{1}"' -f $rulesPath, $InputPath) `
        -RedirectStandardOutput $output -RedirectStandardError (Join-Path $root "$Name.stderr") -PassThru -NoNewWindow
    try {
        if (-not $replay.WaitForExit(15000)) { throw "Timeout no replay $Name." }
        if ($replay.ExitCode -ne 0) { throw "Falha no replay $Name; consultar o log local." }
    } finally {
        try { if (-not $replay.HasExited) { $replay.Kill() } } catch [InvalidOperationException] {}
        $replay.Dispose()
    }
    $timer.Stop()

    $alerts = [IO.File]::ReadAllLines($output)
    $delay = $null
    if ($alerts.Count -gt 0) {
        # Usar o texto UTC original; PowerShell recentes podem converter timestamps em DateTime.
        $timestamp = [regex]::Match($alerts[0], '"timestamp_utc":"([^"]+)"')
        if (-not $timestamp.Success) { throw "Primeiro alerta sem timestamp." }
        $delay = ([DateTimeOffset]::Parse($timestamp.Groups[1].Value) - $firstAction).TotalMilliseconds
    }
    [ordered]@{
        alerts = $alerts.Count
        replay_ms = $timer.ElapsedMilliseconds
        first_action_to_trigger_observation_ms = $delay
    }
}

[ordered]@{
    scenario = $Scenario
    native_capture = $true
    events = $lines.Count
    capture_cpu_ms_last_sample = $cpuMs
    capture_peak_working_set_bytes_last_sample = $peakWorkingSet
    context = Measure-Replay "files-context-rules.yaml" $events "context"
    count_only_projection = Measure-Replay "files-rules.yaml" $projection "legacy-projection"
} | ConvertTo-Json -Depth 5
