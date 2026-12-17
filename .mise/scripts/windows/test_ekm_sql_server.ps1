# ============================================================================
# test_ekm_sql_server.ps1 -- Cosmian/ekm_sql_server integration tests against this KMS build.
#
# The EKM provider is a Windows DLL loaded in-process by sqlservr.exe, so the only
# faithful test is a real SQL Server. The script:
#   1. Installs SQL Server 2022 Developer (the runner image ships no engine) unless present.
#      Not 2025: the provider repo documents an unresolved Msg 33029 on that version.
#   2. Builds this repository's KMS and starts it with mTLS on 127.0.0.1:9998
#      (test_data/configs/server/test/ekm_sql_server_mtls.toml).
#   3. Clones Cosmian/ekm_sql_server and runs its scripts\Run-CiIntegration.ps1, which owns
#      "how to test the DLL" (build, sign, deploy, tests). This script owns "which KMS".
#
# The cheap KMIP-level contract check stays in crate/server/src/tests/ekm_provider.rs.
#
# Prerequisites: Windows runner (windows-2022), Administrator, Rust (MSVC), vcpkg, LLVM, git.
# KMS build prerequisites are those of test_cng_ksp.ps1 (static OpenSSL).
#
# Usage (repository root, elevated):
#   pwsh -NoProfile -ExecutionPolicy Bypass -File .mise/scripts/windows/test_ekm_sql_server.ps1
# ============================================================================
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$ProgressPreference = "SilentlyContinue"

# -- Configuration ------------------------------------------------------------

# Commit of Cosmian/ekm_sql_server (branch, tag or SHA also work) to test. Pinned, so that a
# change merged into the provider's `main` cannot turn KMS builds red. Bump it deliberately,
# in a PR that shows this unit green: the provider's own CI is a build only.
# Pin: main after PR #8 (suite fixed for 0.2.0, shared tokio runtime, key activation).
$EkmRef = "f0286be8a401e9b51f60fe1f7a5f55f586f42a67"
$EkmRepoUrl = "https://github.com/Cosmian/ekm_sql_server"

# SQL Server 2022 Developer edition (has the Enterprise EKM feature; free for dev/test).
$SqlIsoUrl = "https://download.microsoft.com/download/3/8/d/38de7036-2433-4207-8eae-06e247e17b25/SQLServer2022-x64-ENU-Dev.iso"
$SqlIsoSha256 = "80D2CD75DD2B28098C0182F50AD86BD44F9B3A9F357C30FF617480A1497DAFFD"
$SqlServiceName = "MSSQLSERVER"

$KMS_PORT = 9998
$FEATURES = "non-fips"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$KmsExe = Join-Path $RepoRoot "target\debug\cosmian_kms.exe"
$KmsConfig = Join-Path $RepoRoot "test_data\configs\server\test\ekm_sql_server_mtls.toml"
$ClientCert = Join-Path $RepoRoot "test_data\certificates\client_server\user\user.client.acme.com.crt"
$ClientKey = Join-Path $RepoRoot "test_data\certificates\client_server\user\user.client.acme.com.key"

$WorkRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$KmsLog = Join-Path $WorkRoot "kms-ekm-test.log"
$EkmDir = Join-Path $WorkRoot "ekm_sql_server"
$EkmLogOut = Join-Path $WorkRoot "ekm-logs"
# INSTALLSQLDATADIR: root of the system and user databases and of the engine's error log.
$script:SqlDataRoot = Join-Path $env:ProgramFiles "Microsoft SQL Server"

# -- Helpers ------------------------------------------------------------------

function Write-Step { param([string]$Msg) Write-Host "`n=== $Msg ===" -ForegroundColor Cyan }
function Write-Ok { param([string]$Msg) Write-Host "  [OK] $Msg" -ForegroundColor Green }

# Run a native program and fail on a non-zero exit code. stderr is not turned into
# PowerShell errors: cargo, git and vcpkg report progress there.
function Invoke-Native {
    param([string]$Program, [string[]]$Arguments, [string]$FailMessage)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Program @Arguments
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previous
    }
    if ($exitCode -ne 0) {
        throw "$FailMessage (exit code $exitCode)"
    }
}

# True when sqlcmd can run a query against the default instance with Windows authentication.
function Test-SqlServerReady {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & sqlcmd -S localhost -E -b -Q "SELECT 1" *> $null
        return ($LASTEXITCODE -eq 0)
    }
    catch { return $false }
    finally { $ErrorActionPreference = $previous }
}

# Largest physical sector size fsutil reports for a volume such as "C:". SQL Server supports
# 512 and 4096 bytes only.
function Get-PhysicalSectorSize {
    param([string]$Volume)
    $lines = Invoke-Native fsutil.exe @("fsinfo", "sectorinfo", $Volume) "fsutil fsinfo sectorinfo $Volume failed"
    $sizes = @($lines | Select-String 'PhysicalBytesPerSectorFor(?:Atomicity|Performance)\s*:\s*(\d+)' |
        ForEach-Object { [int]$_.Matches[0].Groups[1].Value })
    if ($sizes.Count -eq 0) { throw "fsutil fsinfo sectorinfo $Volume reported no physical sector size" }
    return ($sizes | Measure-Object -Maximum).Maximum
}

# Some Azure hosts of the hosted runners (NVMe v6 series) report 8 KB physical sectors: SQL Server
# then cannot open master.mdf and setup fails with 0x851A0019. A VHDX exposes the physical sector
# size of its header (512 or 4096, MS-VHDX) whatever the host disk. Returns the data directory.
# The VHDX also hosts the instance directory (see Install-SqlServer).
function New-SqlDataVolume {
    $vhdx = Join-Path $WorkRoot "sqlserver-data.vhdx"
    $diskpartScript = Join-Path $WorkRoot "sqlserver-data.diskpart"
    Set-Content -Path $diskpartScript -Encoding ascii -Value @(
        "create vdisk file=`"$vhdx`" maximum=8192 type=expandable",
        "attach vdisk",
        "create partition primary",
        "format fs=ntfs quick label=SQLDATA",
        "assign"
    )
    # Out-Host: diskpart output must not become this function's return value.
    Invoke-Native diskpart.exe @("/s", $diskpartScript) "Creating the SQL Server data VHDX failed" | Out-Host
    $drive = "$((Get-Volume -FileSystemLabel "SQLDATA").DriveLetter):"
    $sectorSize = Get-PhysicalSectorSize $drive
    if ($sectorSize -gt 4096) {
        throw "SQL Server data volume $drive reports $sectorSize-byte physical sectors; SQL Server supports at most 4096"
    }
    Write-Ok "SQL Server databases on $drive (VHDX, $sectorSize-byte physical sectors)"
    return "$drive\SQLData"
}

# Best effort, on failure: the engine's error log explains start failures (setup 0x851A0019) and
# crashes. The CI leg uploads $EkmLogOut.
function Save-SqlServerErrorLog {
    $logs = @(Get-ChildItem -Path (Join-Path $script:SqlDataRoot "MSSQL*\MSSQL\Log\ERRORLOG*") -ErrorAction SilentlyContinue)
    if ($logs.Count -eq 0) { return }
    $dest = Join-Path $EkmLogOut "sqlserver"
    New-Item -ItemType Directory -Force -Path $dest -ErrorAction Continue | Out-Null
    $logs | Copy-Item -Destination $dest -Force -ErrorAction Continue
}

function Install-SqlServer {
    if (Get-Service -Name $SqlServiceName -ErrorAction SilentlyContinue) {
        Write-Ok "SQL Server service '$SqlServiceName' already installed"
        return
    }
    Write-Step "Installing SQL Server 2022 Developer"
    $iso = Join-Path $WorkRoot "SQLServer2022-x64-ENU-Dev.iso"
    Invoke-Native curl.exe @("--location", "--fail", "--retry", "3", "--silent", "--show-error",
        "--output", $iso, $SqlIsoUrl) "SQL Server ISO download failed"
    $hash = (Get-FileHash -Algorithm SHA256 -Path $iso).Hash
    if ($hash -ne $SqlIsoSha256) {
        throw "SQL Server ISO SHA-256 mismatch: expected $SqlIsoSha256, got $hash. " +
        "Confirm the Microsoft-hosted file, then re-pin `$SqlIsoSha256`."
    }
    $programFilesDrive = Split-Path -Qualifier $env:ProgramFiles
    Write-Host "Physical sector size of $programFilesDrive is $(Get-PhysicalSectorSize $programFilesDrive) bytes (SQL Server supports 512 and 4096)"

    $mounted = $false
    try {
        $image = Mount-DiskImage -ImagePath $iso -PassThru
        $mounted = $true
        $drive = ($image | Get-Volume).DriveLetter
        $setupArgs = @(
            "/Q", "/IACCEPTSQLSERVERLICENSETERMS", "/ACTION=Install", "/FEATURES=SQLENGINE",
            "/INSTANCENAME=MSSQLSERVER",
            # Quoted by hand: Start-Process joins the array without quoting. The service account
            # defaults to NT SERVICE\MSSQLSERVER, which the provider scripts expect.
            "/SQLSYSADMINACCOUNTS=`"$env:USERDOMAIN\$env:USERNAME`"",
            "/SKIPRULES=RebootRequiredCheck"
        )
        # CI only: diskpart attachments do not survive a reboot, so a developer machine would lose the
        # instance's databases.
        if ($env:GITHUB_ACTIONS -eq "true") {
            $script:SqlDataRoot = New-SqlDataVolume
            # INSTANCEDIR too: the resource database (mssqlsystemresource.mdf/.ldf) lives in the
            # instance's Binn directory, not under INSTALLSQLDATADIR. On an 8 KB-sector system
            # volume it fails to open and setup ends with 0x851A001A.
            $instanceDir = "$(Split-Path -Qualifier $script:SqlDataRoot)\SQLInstance"
            $setupArgs += "/INSTALLSQLDATADIR=`"$script:SqlDataRoot`"", "/INSTANCEDIR=`"$instanceDir`""
        }
        $setup = Start-Process -FilePath "${drive}:\setup.exe" -ArgumentList $setupArgs -Wait -PassThru
        # 3010 = success, reboot pending (not needed for the engine to run).
        if ($setup.ExitCode -notin 0, 3010) {
            $summary = Get-ChildItem "C:\Program Files\Microsoft SQL Server\*\Setup Bootstrap\Log\Summary.txt" -ErrorAction SilentlyContinue |
            Select-Object -First 1
            if ($summary) { Get-Content $summary.FullName | Write-Host }
            throw "SQL Server setup failed (exit code $($setup.ExitCode))"
        }
    }
    finally {
        if ($mounted) { Dismount-DiskImage -ImagePath $iso | Out-Null }
        Remove-Item $iso -Force -ErrorAction SilentlyContinue
    }
}

function Wait-ForSqlServer {
    param([int]$TimeoutSec = 120)
    # sqlcmd ships with the runner image (Client SDK ODBC tools) but may not be on PATH.
    if (-not (Get-Command sqlcmd -ErrorAction SilentlyContinue)) {
        $env:PATH += ";C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn"
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if (Test-SqlServerReady) { return }
        Start-Sleep -Seconds 3
    }
    throw "SQL Server did not accept connections within $TimeoutSec s"
}

# The KMS serves TLS with mandatory client certificates: a plain TCP connect is the readiness probe.
function Wait-ForKms {
    param([int]$TimeoutSec = 60)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        if ($script:KmsProcess.HasExited) { return $false }
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $client.Connect("127.0.0.1", $KMS_PORT)
            return $true
        }
        catch { Start-Sleep -Milliseconds 500 }
        finally { $client.Dispose() }
    }
    return $false
}

$script:KmsProcess = $null

function Start-KmsServer {
    Write-Step "Starting KMS (mTLS, port $KMS_PORT)"
    # The config uses paths relative to the repository root.
    $script:KmsProcess = Start-Process -FilePath $KmsExe -ArgumentList "-c", $KmsConfig `
        -WorkingDirectory $RepoRoot -PassThru -NoNewWindow `
        -RedirectStandardOutput $KmsLog -RedirectStandardError "$KmsLog.err"
    if (-not (Wait-ForKms -TimeoutSec 60)) {
        foreach ($f in $KmsLog, "$KmsLog.err") {
            if (Test-Path $f) { Get-Content $f -Tail 40 | Write-Host }
        }
        throw "KMS did not start within 60 s. Log: $KmsLog"
    }
    Write-Ok "KMS running (PID $($script:KmsProcess.Id))"
}

function Stop-KmsServer {
    if ($null -ne $script:KmsProcess -and -not $script:KmsProcess.HasExited) {
        Write-Step "Stopping KMS (PID $($script:KmsProcess.Id))"
        Stop-Process -Id $script:KmsProcess.Id -Force -ErrorAction SilentlyContinue
        $script:KmsProcess.WaitForExit(5000) | Out-Null
    }
}

# Common name of a PEM certificate: the KMS username of an mTLS client, and the value the
# provider requires as the `username` of its [[kms.certificates]] entry.
function Get-CertificateCommonName {
    param([string]$PemPath)
    $base64 = (Get-Content $PemPath | Where-Object { $_ -notmatch '^-----' }) -join ''
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (, [Convert]::FromBase64String($base64))
    return $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
}

# Clone `$EkmRef` (branch, tag or commit) of the provider repository.
function Get-EkmSource {
    Write-Step "Fetching $EkmRepoUrl @ $EkmRef"
    if (Test-Path $EkmDir) { Remove-Item -Recurse -Force $EkmDir }
    New-Item -ItemType Directory -Force -Path $EkmDir | Out-Null
    Push-Location $EkmDir
    try {
        Invoke-Native git @("init", "--quiet") "git init failed"
        Invoke-Native git @("fetch", "--quiet", "--depth", "1", $EkmRepoUrl, $EkmRef) "git fetch of $EkmRef failed"
        Invoke-Native git @("checkout", "--quiet", "FETCH_HEAD") "git checkout failed"
        Invoke-Native git @("log", "-1", "--oneline") "git log failed"
    }
    finally { Pop-Location }
}

# The provider links OpenSSL statically (vcpkg manifest of the ekm repository) and needs
# libclang for bindgen; same setup as its own build workflow. The runner ships LLVM.
function Set-EkmBuildEnvironment {
    Write-Step "Installing the provider's OpenSSL (vcpkg x64-windows-static)"
    Push-Location $EkmDir
    try {
        # Strawberry Perl is preinstalled: stops vcpkg from downloading one from GitHub.
        $env:PERL = "C:\Strawberry\perl\bin\perl.exe"
        $env:PERL_ROOT = "C:\Strawberry\perl"
        $attempt = 0
        while ($true) {
            $attempt++
            try {
                Invoke-Native vcpkg @("install", "--triplet", "x64-windows-static") "vcpkg install failed"
                break
            }
            catch {
                if ($attempt -ge 3) { throw }
                Start-Sleep -Seconds (10 * $attempt)
            }
        }
    }
    finally {
        Remove-Item Env:PERL, Env:PERL_ROOT -ErrorAction SilentlyContinue
        Pop-Location
    }
    $env:OPENSSL_DIR = Join-Path $EkmDir "vcpkg_installed\x64-windows-static"
    $env:OPENSSL_STATIC = "1"
    $llvm = "C:\Program Files\LLVM\bin"
    if (-not (Test-Path (Join-Path $llvm "libclang.dll"))) {
        throw "libclang.dll not found in $llvm (required by the provider's bindgen build)"
    }
    $env:LIBCLANG_PATH = $llvm
}

# -- Run ----------------------------------------------------------------------

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $IsAdmin) {
    throw "Administrator rights are required (SQL Server install, provider registration, service restart)."
}

try {
    Install-SqlServer
    Wait-ForSqlServer

    Write-Step "Building the KMS server"
    # An old process would lock the binary.
    Get-Process cosmian_kms -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Push-Location $RepoRoot
    try {
        # Static OpenSSL from the vcpkg install of test-group.yml: manifest mode (project-relative)
        # or classic mode, as in cargo_test.ps1.
        $manifestDir = Join-Path $RepoRoot "vcpkg_installed\x64-windows-static"
        $env:OPENSSL_DIR = if (Test-Path $manifestDir) { $manifestDir }
        else { "$env:VCPKG_INSTALLATION_ROOT\packages\openssl_x64-windows-static" }
        Invoke-Native cargo @("build", "-p", "cosmian_kms_server", "--bin", "cosmian_kms", "--features", $FEATURES) "Failed to build the KMS server"
    }
    finally { Pop-Location }
    if (-not (Test-Path $KmsExe)) { throw "KMS binary not found at $KmsExe" }

    Start-KmsServer

    Get-EkmSource
    Set-EkmBuildEnvironment

    $kmsUsername = Get-CertificateCommonName $ClientCert
    Write-Host "KMS client identity (certificate CN): $kmsUsername"

    Write-Step "Running the EKM SQL Server integration suite"
    $env:EKM_LOG_OUT = $EkmLogOut
    # Windows PowerShell 5.1, as the provider's operator scripts are written for it.
    Invoke-Native powershell.exe @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
        (Join-Path $EkmDir "scripts\Run-CiIntegration.ps1"),
        "-KmsClientCert", $ClientCert, "-KmsClientKey", $ClientKey,
        "-KmsUsername", $kmsUsername, "-SqlServiceName", $SqlServiceName) "EKM SQL Server integration tests failed"
    Write-Ok "EKM SQL Server integration tests passed"
}
catch {
    Save-SqlServerErrorLog
    throw
}
finally {
    Stop-KmsServer
}
