<#
.SYNOPSIS
  Install a Windows KMS server installer silently, smoke-test the installed service, uninstall.

.DESCRIPTION
  Needs an elevated shell: the installer registers the machine service CosmianKMS.
  Flow (the package is always uninstalled at the end):
    1. silent install (/S),
    2. package layout (and, for the FIPS variant, the OpenSSL FIPS provider files),
    3. FIPS variant: the service environment holds OPENSSL_CONF / OPENSSL_MODULES /
       OPENSSL_CONF_INCLUDE pointing into the install directory,
    4. the service runs and answers GET /version (the FIPS server proves it loaded fips.dll);
       a fresh install binds 127.0.0.1, so no unauthenticated opt-in is needed,
    4b. the install lives under Program Files, standard users cannot write the binary and
       cannot read data, logs or kms.toml, the database is created in <dir>\data (not in
       %SystemRoot%\System32\cosmian-kms), and the service restarts on failure,
    4c. the service writes a rolling log file in <dir>\logs holding the start banner and the
       OpenSSL provider line (the SCM start-up loads the providers),
    4d. cosmian_kms --support-bundle, run from a console while the service runs, writes a
       bundle that contains the rolling log,
    4e. cosmian_kms upgrade is refused with a pointer to the installer,
    5. FIPS variant: without OPENSSL_* the server must refuse to start (fail closed),
    6. FIPS variant: openssl\cosmian_kms_fips.cmd starts a working server on its own,
    7. a silent reinstall over the running install keeps the edited kms.toml and writes the
       packaged template to kms.toml.new, and the service still answers,
    8. uninstall removes the service and the binary.

.EXAMPLE
  .\.mise\scripts\windows\test_windows_package.ps1 -Installer target\release\cosmian-kms-server-fips-static-openssl_<ver>_x86_64.exe -Variant fips
#>
param(
    [Parameter(Mandatory)][string]$Installer,
    [ValidateSet("non-fips", "fips")][string]$Variant = "fips"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot "common.ps1")

if (-not (Test-IsAdministrator)) {
    throw "run from an elevated shell (installer registers a machine service)"
}

$ServiceName = "CosmianKMS"
$ServiceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
$VersionUri = "http://127.0.0.1:9998/version"
$OpenSslVars = @("OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_CONF_INCLUDE")
$script:ChecksOk = $false

function Install-KmsPackage {
    Write-Step "Silent install of $Installer"
    $p = Start-Process -FilePath $Installer -ArgumentList "/S" -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "the installer exited with code $($p.ExitCode)" }
}

# Directory of the service executable, from the ImagePath of the service.
function Get-InstalledKmsDir {
    if (-not (Test-Path $ServiceKey)) { throw "service $ServiceName is not registered" }
    $imagePath = (Get-ItemProperty $ServiceKey).ImagePath
    if ($imagePath -notmatch '^"([^"]+)"') { throw "unexpected ImagePath of $ServiceName : $imagePath" }
    return Split-Path -Parent $Matches[1]
}

function Assert-File {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "missing file: $Path" }
}

function Assert-PackageLayout {
    param([string]$Dir, [string]$Variant)
    Write-Step "Package layout ($Variant)"
    Assert-File (Join-Path $Dir "cosmian_kms.exe")
    Assert-File (Join-Path $Dir "kms.toml")
    $variantFile = Join-Path $Dir "openssl\variant.txt"
    Assert-File $variantFile
    $actual = (Get-Content -Raw -LiteralPath $variantFile).Trim()
    if ($actual -ne $Variant) { throw "openssl\variant.txt says '$actual', expected '$Variant'" }
    if ($Variant -eq "fips") {
        foreach ($rel in @("openssl\ssl\openssl.cnf", "openssl\ssl\fipsmodule.cnf",
                "openssl\ossl-modules\fips.dll", "openssl\cosmian_kms_fips.cmd")) {
            Assert-File (Join-Path $Dir $rel)
        }
        if (-not (Select-String -LiteralPath (Join-Path $Dir "openssl\ssl\openssl.cnf") -SimpleMatch -Quiet -Pattern ".include fipsmodule.cnf")) {
            throw "openssl.cnf lacks '.include fipsmodule.cnf'"
        }
    }
    Write-Host "OK: package layout"
}

function Assert-ServiceEnvironment {
    param([string]$Dir)
    Write-Step "Service environment"
    $props = Get-ItemProperty $ServiceKey
    if (-not $props.PSObject.Properties["Environment"]) { throw "service $ServiceName has no Environment value" }
    $expected = @(
        "OPENSSL_CONF=$Dir\openssl\ssl\openssl.cnf",
        "OPENSSL_MODULES=$Dir\openssl\ossl-modules",
        "OPENSSL_CONF_INCLUDE=$Dir\openssl\ssl"
    )
    $actual = @($props.Environment)
    if ((($actual | Sort-Object) -join "`n") -ne (($expected | Sort-Object) -join "`n")) {
        throw "unexpected service environment:`n$($actual -join "`n")`nexpected:`n$($expected -join "`n")"
    }
    Write-Host "OK: service environment"
}

# Everything needed to tell why the service did not reach Running, printed before failing.
function Write-ServiceDiagnostics {
    param([string]$Dir)
    Write-Step "Diagnostics: service did not reach Running"
    & sc.exe query $ServiceName | ForEach-Object { Write-Host "$_" }
    Get-ChildItem -LiteralPath $Dir -Recurse -Filter "*log*" -File -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "--- $($_.FullName)"
        Get-Content -LiteralPath $_.FullName -Tail 60 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "$_" }
    }
    Get-WinEvent -FilterHashtable @{ LogName = "Application", "System"; StartTime = (Get-Date).AddMinutes(-10) } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match "CosmianKMS|cosmian_kms" } | Select-Object -First 10 |
        ForEach-Object { Write-Host "[$($_.LogName)] $($_.ProviderName): $($_.Message)" }
    # Same command line as the service, from a console, to capture the server's own output.
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
    $out = Join-Path $env:TEMP "kms-console.out"
    $err = Join-Path $env:TEMP "kms-console.err"
    $envVars = @{}
    foreach ($name in $OpenSslVars) { $envVars[$name] = [Environment]::GetEnvironmentVariable($name, "Machine") }
    if (-not $envVars["OPENSSL_CONF"]) {
        $envVars["OPENSSL_CONF"] = "$Dir\openssl\ssl\openssl.cnf"
        $envVars["OPENSSL_MODULES"] = "$Dir\openssl\ossl-modules"
        $envVars["OPENSSL_CONF_INCLUDE"] = "$Dir\openssl\ssl"
    }
    $p = Invoke-WithEnv $envVars {
        Start-Process -FilePath (Join-Path $Dir "cosmian_kms.exe") -ArgumentList "-c", "`"$Dir\kms.toml`"" `
            -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -WindowStyle Hidden
    }
    $null = $p.Handle
    $null = $p.WaitForExit(20000)
    Write-Host "console run: exited=$($p.HasExited) code=$(if ($p.HasExited) { $p.ExitCode })"
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    foreach ($f in @($out, $err)) {
        Write-Host "--- $f"
        Get-Content -LiteralPath $f -Tail 60 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "$_" }
    }
}

function Assert-ServiceAnswers {
    param([string]$Dir)
    Write-Step "Service $ServiceName"
    $svc = Get-Service $ServiceName
    if ($svc.Status -ne "Running") {
        try { $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(60)) } catch { }
        $svc.Refresh()
    }
    if ($svc.Status -ne "Running") {
        Write-ServiceDiagnostics -Dir $Dir
        throw "service $ServiceName is $($svc.Status), expected Running"
    }
    $resp = Wait-ForHttp $VersionUri 90
    Write-Host "OK: GET /version -> $($resp.StatusCode): $($resp.Content)"
}

# Files of the legacy 5.x database location (%SystemRoot%\System32\cosmian-kms): name -> last write time.
function Get-LegacySystem32Snapshot {
    $legacy = Join-Path $env:SystemRoot "System32\cosmian-kms"
    $snapshot = @{}
    if (Test-Path -LiteralPath $legacy) {
        foreach ($f in Get-ChildItem -LiteralPath $legacy -Recurse -File -Force) {
            $snapshot[$f.FullName] = $f.LastWriteTimeUtc
        }
    }
    return $snapshot
}

# Principals that must not write the service binary nor read its data (well-known SIDs: no
# dependency on localized names).
$UnprivilegedSids = @("S-1-5-32-545", "S-1-5-11", "S-1-1-0") # Users, Authenticated Users, Everyone

# $WriteOnly: only write-like rights are forbidden (directory and binary, which standard users
# may read); otherwise any allow rule for those principals is forbidden (data, logs, kms.toml).
function Assert-NoUnprivilegedAccess {
    param([string]$Path, [switch]$WriteOnly)
    $rights = [System.Security.AccessControl.FileSystemRights]
    $writeMask = $rights::WriteData -bor $rights::AppendData -bor $rights::WriteAttributes -bor
        $rights::WriteExtendedAttributes -bor $rights::Delete -bor $rights::DeleteSubdirectoriesAndFiles -bor
        $rights::ChangePermissions -bor $rights::TakeOwnership
    # Ask for SIDs directly: translating NTAccount names throws on unmappable (orphaned) entries.
    $sidType = [System.Security.Principal.SecurityIdentifier]
    foreach ($rule in (Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, $sidType)) {
        if ($rule.AccessControlType -ne "Allow") { continue }
        $sid = $rule.IdentityReference.Value
        if ($sid -notin $UnprivilegedSids) { continue }
        if (-not $WriteOnly -or (($rule.FileSystemRights -band $writeMask) -ne 0)) {
            $who = try { $rule.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch { $sid }
            throw "$Path grants $($rule.FileSystemRights) to $who (must not for standard users)"
        }
    }
}

# The service runs as LocalSystem: its files must not be user-writable, and its key database,
# logs and configuration must not be user-readable. The database must be created under the
# install directory, not relative to the SCM's working directory (System32).
function Assert-InstallLocationAndData {
    param([string]$Dir, [hashtable]$LegacyBefore)
    Write-Step "Install location, ACLs and data directory"
    if (-not $Dir.StartsWith($env:ProgramFiles, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "installed in '$Dir', expected a directory under $env:ProgramFiles"
    }
    Assert-NoUnprivilegedAccess -Path $Dir -WriteOnly
    Assert-NoUnprivilegedAccess -Path (Join-Path $Dir "cosmian_kms.exe") -WriteOnly
    foreach ($rel in @("data", "logs", "kms.toml")) {
        Assert-NoUnprivilegedAccess -Path (Join-Path $Dir $rel)
    }
    Assert-File (Join-Path $Dir "data\sqlite-data\kms.db")
    $after = Get-LegacySystem32Snapshot
    foreach ($path in $after.Keys) {
        if (-not $LegacyBefore.ContainsKey($path) -or $LegacyBefore[$path] -ne $after[$path]) {
            throw "the service wrote to the legacy location $path instead of $Dir\data"
        }
    }
    $qc = (& sc.exe qc $ServiceName | Out-String)
    if ($qc -notmatch "AUTO_START") { throw "service $ServiceName is not AUTO_START:`n$qc" }
    $qfailure = (& sc.exe qfailure $ServiceName | Out-String)
    if ($qfailure -notmatch "FAILURE_ACTIONS") { throw "service $ServiceName has no recovery actions:`n$qfailure" }
    Write-Host "OK: install location, ACLs, data directory and recovery actions"
}

# A reinstall over an existing install must keep the operator's kms.toml (not overwrite it with
# the packaged template) and drop the template next to it as kms.toml.new.
function Assert-ReinstallKeepsConfig {
    param([string]$Dir)
    Write-Step "Reinstall keeps kms.toml"
    $marker = "# upgrade-check $([guid]::NewGuid())"
    $config = Join-Path $Dir "kms.toml"
    Add-Content -LiteralPath $config -Value $marker
    Install-KmsPackage
    if (-not (Select-String -LiteralPath $config -SimpleMatch -Quiet -Pattern $marker)) {
        throw "kms.toml was overwritten by the reinstall (marker '$marker' lost)"
    }
    Assert-File (Join-Path $Dir "kms.toml.new")
    Assert-ServiceAnswers -Dir $Dir
    Write-Host "OK: kms.toml kept across the reinstall, template written to kms.toml.new"
}

# Environment that hides the FIPS provider from a child process.
function Get-NoOpenSslEnv {
    $vars = @{}
    foreach ($name in $OpenSslVars) { $vars[$name] = "" }
    return $vars
}

# A FIPS-only server cannot start without the FIPS provider: it must exit non-zero.
function Assert-FailsClosedWithoutProvider {
    param([string]$Dir)
    Write-Step "FIPS server without OPENSSL_* must refuse to start"
    Stop-Service $ServiceName -ErrorAction SilentlyContinue
    $p = Invoke-WithEnv (Get-NoOpenSslEnv) {
        Start-Process -FilePath (Join-Path $Dir "cosmian_kms.exe") `
            -ArgumentList "-c", "`"$Dir\kms.toml`"" -PassThru -WindowStyle Hidden
    }
    try {
        $null = $p.Handle
        if (-not $p.WaitForExit(30000)) {
            throw "FIPS server started without the FIPS provider"
        }
        if ($p.ExitCode -eq 0) { throw "FIPS server exited with code 0 without the FIPS provider" }
        Write-Host "OK: exited with code $($p.ExitCode) without the FIPS provider"
    } finally {
        if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    }
}

# openssl\cosmian_kms_fips.cmd sets the environment itself.
function Assert-LauncherWorks {
    param([string]$Dir)
    Write-Step "openssl\cosmian_kms_fips.cmd"
    Stop-Service $ServiceName -ErrorAction SilentlyContinue
    $launcher = Join-Path $Dir "openssl\cosmian_kms_fips.cmd"
    $p = Invoke-WithEnv (Get-NoOpenSslEnv) {
        Start-Process -FilePath $env:ComSpec `
            -ArgumentList "/c `"`"$launcher`" -c `"$Dir\kms.toml`"`"" -PassThru -WindowStyle Hidden
    }
    try {
        $resp = Wait-ForHttp $VersionUri 60 $p
        Write-Host "OK: launcher answers GET /version -> $($resp.StatusCode): $($resp.Content)"
    } finally {
        if (-not $p.HasExited) { & taskkill /T /F /PID $p.Id | Out-Null }
        $p.WaitForExit(10000) | Out-Null
    }
}

# The service writes rolling log files under <dir>\logs (installer sets rolling_log_dir). The start
# banner and the provider line are logged by the start-up shared with the console path, so
# this also proves the SCM path loads the OpenSSL providers.
function Assert-RollingLogFile {
    param([string]$Dir, [string]$Variant)
    Write-Step "Rolling log file and OpenSSL provider of the service"
    $files = @(Get-ChildItem -LiteralPath (Join-Path $Dir "logs") -Filter "kms.*" -File -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { throw "no rolling log file kms.* in $Dir\logs" }
    $text = ($files | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw }) -join "`n"
    if ($text -notmatch [regex]::Escape("Starting Cosmian KMS server")) {
        throw "the rolling log has no start banner"
    }
    $provider = if ($Variant -eq "fips") { "Load FIPS provider" } else { "Load legacy provider" }
    if ($text -notmatch [regex]::Escape($provider)) {
        throw "the rolling log has no '$provider' line: the service did not load the OpenSSL provider"
    }
    Write-Host "OK: rolling log $($files[0].Name) holds the start banner and '$provider'"
}

# `cosmian_kms --support-bundle` run from a console while the service runs: it writes the
# bundle into the working directory and must be able to read the live log file.
function Assert-HostSupportBundle {
    param([string]$Dir, [string]$Variant)
    Write-Step "Host support bundle (--support-bundle)"
    $work = Join-Path $env:TEMP "kms-support-bundle-test"
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
        $stdout = Join-Path $work "stdout.txt"
        if ($Variant -eq "fips") {
            $launcher = Join-Path $Dir "openssl\cosmian_kms_fips.cmd"
            $p = Start-Process -FilePath $env:ComSpec `
                -ArgumentList "/c `"`"$launcher`" -c `"$Dir\kms.toml`" --support-bundle`"" `
                -WorkingDirectory $work -Wait -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout
        } else {
            $p = Start-Process -FilePath (Join-Path $Dir "cosmian_kms.exe") `
                -ArgumentList "-c", "`"$Dir\kms.toml`"", "--support-bundle" `
                -WorkingDirectory $work -Wait -PassThru -WindowStyle Hidden -RedirectStandardOutput $stdout
        }
        $out = Get-Content -LiteralPath $stdout -Raw
        if ($p.ExitCode -ne 0) { throw "--support-bundle exited with code $($p.ExitCode): $out" }
        if ($out -notmatch "Support bundle written to") { throw "unexpected --support-bundle output: $out" }
        $bundles = @(Get-ChildItem -LiteralPath $work -Filter "kms-support-bundle-*.tar.gz" -File)
        if ($bundles.Count -ne 1) { throw "expected exactly one bundle in $work, found $($bundles.Count)" }
        $magic = [System.IO.File]::ReadAllBytes($bundles[0].FullName)[0..1]
        if ($magic[0] -ne 0x1f -or $magic[1] -ne 0x8b) { throw "the bundle is not a gzip file" }
        $listing = (& tar.exe -tzf $bundles[0].FullName) -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "tar.exe could not list the bundle" }
        if ($listing -notmatch "/logs/kms\.") { throw "the bundle holds no log file:`n$listing" }
        Write-Host "OK: support bundle $($bundles[0].Name) written with the rolling log"
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# `cosmian_kms upgrade` only supports Linux packages: Windows must point to the installer.
function Assert-UpgradeRefused {
    param([string]$Dir)
    Write-Step "cosmian_kms upgrade is refused with a pointer to the installer"
    $stderr = Join-Path $env:TEMP "kms-upgrade-stderr.txt"
    try {
        $p = Start-Process -FilePath (Join-Path $Dir "cosmian_kms.exe") -ArgumentList "upgrade" `
            -Wait -PassThru -WindowStyle Hidden -RedirectStandardError $stderr
        $err = Get-Content -LiteralPath $stderr -Raw
        if ($p.ExitCode -ne 1) { throw "upgrade exited with code $($p.ExitCode), expected 1: $err" }
        if ($err -notmatch "run the new installer") { throw "unexpected upgrade message: $err" }
        Write-Host "OK: upgrade refused, pointing to the installer"
    } finally {
        Remove-Item -LiteralPath $stderr -Force -ErrorAction SilentlyContinue
    }
}

function Test-ServiceAbsent {
    & sc.exe query $ServiceName | Out-Null
    return ($LASTEXITCODE -eq 1060)
}

# Always runs; a failure here only fails the script when the checks themselves passed.
function Remove-KmsPackage {
    param([string]$Dir)
    Write-Step "Uninstall"
    try {
        if (-not $Dir) {
            try { $Dir = Get-InstalledKmsDir } catch { Write-Host "nothing installed"; return }
        }
        Stop-Service $ServiceName -ErrorAction SilentlyContinue
        $uninstaller = Join-Path $Dir "uninstall.exe"
        Assert-File $uninstaller
        # The NSIS uninstaller relaunches a temporary copy of itself and returns at once: poll.
        Start-Process -FilePath $uninstaller -ArgumentList "/S" -Wait
        $deadline = (Get-Date).AddSeconds(90)
        while ((Get-Date) -lt $deadline -and
            -not ((Test-ServiceAbsent) -and -not (Test-Path -LiteralPath (Join-Path $Dir "cosmian_kms.exe")))) {
            Start-Sleep -Seconds 1
        }
        if (-not (Test-ServiceAbsent)) { throw "service $ServiceName still registered after uninstall" }
        if (Test-Path -LiteralPath (Join-Path $Dir "cosmian_kms.exe")) { throw "cosmian_kms.exe still present after uninstall" }
        Write-Host "OK: uninstalled (service removed, binary removed)"
    } catch {
        if ($script:ChecksOk) { throw }
        Write-Warning "uninstall failed: $_"
    }
}

$installedDir = $null
$legacyBefore = Get-LegacySystem32Snapshot
try {
    Install-KmsPackage
    $installedDir = Get-InstalledKmsDir
    Write-Host "Installed in $installedDir"
    Assert-PackageLayout -Dir $installedDir -Variant $Variant
    if ($Variant -eq "fips") { Assert-ServiceEnvironment -Dir $installedDir }
    Assert-ServiceAnswers -Dir $installedDir
    Assert-RollingLogFile -Dir $installedDir -Variant $Variant
    Assert-HostSupportBundle -Dir $installedDir -Variant $Variant
    Assert-UpgradeRefused -Dir $installedDir
    Assert-InstallLocationAndData -Dir $installedDir -LegacyBefore $legacyBefore
    if ($Variant -eq "fips") {
        Assert-FailsClosedWithoutProvider -Dir $installedDir
        Assert-LauncherWorks -Dir $installedDir
    }
    Assert-ReinstallKeepsConfig -Dir $installedDir
    $script:ChecksOk = $true
} finally {
    Remove-KmsPackage -Dir $installedDir
}
Write-Host "`nWindows package smoke test ($Variant): all checks passed" -ForegroundColor Green
# Test-ServiceAbsent leaves sc.exe's 1060 in $LASTEXITCODE, which a `pwsh` CI step would return as its exit code.
$global:LASTEXITCODE = 0
