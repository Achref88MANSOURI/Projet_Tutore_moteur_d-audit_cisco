param(
    [string]$Root = (Join-Path $PSScriptRoot '../..'),
    [string]$InputDirectory = 'resources/huawei/corpora/test-huwei',
    [string]$OutputDirectory = 'resources/private/runs/huawei_batch_results',
    [ValidateSet('huawei-netengine-v1.0', 'huawei-netengine-v1.1', 'huawei-netengine-v2.0')]
    [string]$Benchmark,
    [string]$Policy = '',
    [int]$Timeout = 300
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath $Root).Path
$Python = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw "Python environment not found: $Python" }
$Batch = Join-Path $PSScriptRoot 'run_huawei_batch.py'
$CliArgs = @($Batch, '--root', $Root, '--input', $InputDirectory, '--output', $OutputDirectory, '--timeout', $Timeout)
if ($Benchmark) { $CliArgs += @('--benchmark', $Benchmark) }
if ($Policy) { $CliArgs += @('--policy', $Policy) }
& $Python @CliArgs
exit $LASTEXITCODE
