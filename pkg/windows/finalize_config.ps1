<#
.SYNOPSIS
    Point the packaged kms.toml at the installer's data and log directories.

.DESCRIPTION
    The Windows service is started by the Service Control Manager with
    C:\Windows\System32 as working directory, and the packaged kms.toml leaves
    `root_data_path` and `rolling_log_dir` commented out. Without this step the
    SQLite database ends up in System32. Already-uncommented keys are never
    touched (operator edits win), so the script is idempotent.

    With -Fresh (the packaged template is the active configuration) the HTTP
    bind address is also changed from 0.0.0.0 to 127.0.0.1: the server refuses
    to start unauthenticated on a non-loopback address, so a fresh install
    would otherwise not start.

    Called by installer.nsi; exits non-zero on any error.
#>
param(
    [Parameter(Mandatory)][string]$Config,
    [Parameter(Mandatory)][string]$DataDir,
    [Parameter(Mandatory)][string]$LogDir,
    [switch]$Fresh
)

$ErrorActionPreference = "Stop"

$text = [System.IO.File]::ReadAllText($Config)

# TOML literal (single-quoted) strings need no backslash escaping. The scriptblock
# evaluator returns the replacement verbatim, so `$` in a path is never interpreted.
function Set-Placeholder([string]$Text, [string]$Key, [string]$Value) {
    $pattern = "(?m)^# $Key = [^\r\n]*"
    $replacement = "$Key = '$Value'"
    $evaluator = { param($m) $replacement }.GetNewClosure()
    $result = [regex]::Replace($Text, $pattern, $evaluator)
    if ($result -eq $Text -and $Text -notmatch "(?m)^$Key\s*=") {
        Write-Warning "$Key is neither set nor present as a commented placeholder in $Config; the service default applies"
    }
    return $result
}

$text = Set-Placeholder $text "root_data_path" $DataDir
$text = Set-Placeholder $text "rolling_log_dir" $LogDir

if ($Fresh) {
    $hostPattern = '(?m)^hostname = "0\.0\.0\.0"(?=\r?$)'
    $count = [regex]::Matches($text, $hostPattern).Count
    if ($count -ne 1) {
        throw "Expected exactly one 'hostname = `"0.0.0.0`"' line in $Config, found $count"
    }
    $text = [regex]::Replace($text, $hostPattern, { param($m) 'hostname = "127.0.0.1"' })
}

# UTF-8 without BOM (Windows PowerShell 5.1 Set-Content -Encoding UTF8 would add one)
[System.IO.File]::WriteAllText($Config, $text, (New-Object System.Text.UTF8Encoding($false)))
