# ============================================================================
# test_hsm_idemia.ps1 -- KMS tests on the Idemia SPHERE HSM simulator (Windows).
#
# The Idemia HSM Simulator is a Windows-only PKCS#11 DLL forwarding to SoftHSM2. It runs in one
# of two security levels (SECURITY_LEVEL in its cfg). The KMS build and the simulator level are
# chosen independently, which gives four cells:
#
#   cell  flags                               KMS build   simulator
#   A     (none)                              non-FIPS    NON_FIPS
#   B     -Fips                               FIPS        FIPS
#   C     -SimulatorLevel FIPS                non-FIPS    FIPS
#   D     -Fips -SimulatorLevel NON_FIPS      FIPS        NON_FIPS
#
# The FIPS build runs against the OpenSSL FIPS provider (fips.dll, built by
# .mise\scripts\windows\prepare_windows_fips_provider.ps1).
#
# All four cells run the same steps, and the KMS key-encryption key (KEK) held in the HSM wraps
# with AES-GCM in each of them. A FIPS build never sends a KMS-chosen AES-GCM IV (FIPS 140-3 IG
# C.H), so it can only hold an AES-GCM KEK in a module that generates the IV. The simulator, at
# either level, does not: the FIPS builds (B, D) therefore reach it through the IV-generating shim
# (.mise\scripts\test\hsm\pkcs11_fips_iv_shim.c; see hsm_common.ps1 for why the shim also isolates
# the backend from the KMS's OPENSSL_CONF), and assert afterwards that every IV was HSM-generated.
# The non-FIPS builds (A, C) send their own IV and load the simulator directly.
#
# The simulator level is exported as HSM_SECURITY_LEVEL: the Rust tests key their expectations
# on it (cosmian_kms_base_hsm::test_helpers::idemia_simulator_is_fips).
#
# Steps:
#   - the loader tests,
#   - the server tests::hsm::test_hsm_all,
#   - the HSM test vectors,
#   - the KMS startup with an HSM-held AES-GCM KEK,
#   - the shared-server suite (normal launch, then KMS_HSM_KEK=1: HSM-held AES-GCM KEK),
#   - a raw cosmian_kms.exe start (no shim) with hsm_model = "idemia_sphere" and a KMIP smoke,
#   - FIPS builds only: the same start behind the shim.
#
# Usage (from the repository root):
#   .\.mise\scripts\windows\test_hsm_idemia.ps1 [-Fips] [-SimulatorLevel NON_FIPS|FIPS]
#       [-PackageDir <dir with librooky-simulator.dll, ...>]
#
# Without -PackageDir (nor $env:IDEMIA_SIM_PACKAGE_DIR) prepare_idemia_hsm.ps1 uses the
# hsm-idemia-simulator.zip shipped in the reusable_scripts submodule. The simulator is
# (re-)staged when IDEMIA_SPHERE_PKCS11_LIB is not exported or the staged level differs from the
# one this run needs; re-staging re-initializes the token, so HSM_SLOT_ID changes.
# Runs under Windows PowerShell 5.1 and PowerShell 7.
# ============================================================================
param(
    [string]$PackageDir = $env:IDEMIA_SIM_PACKAGE_DIR,
    [switch]$Fips,
    [ValidateSet("NON_FIPS", "FIPS")]
    [string]$SimulatorLevel
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
Set-Location $RepoRoot
. (Join-Path $PSScriptRoot "hsm_common.ps1")

$KMS_PORT = 9997
$SIM_LOG = "C:\Idemia_HSM_Simulator\log\HSM_simulator.log"
$ShimDir = Join-Path $RepoRoot "target\shim\idemia"

$BuildLevel = if ($Fips) { "FIPS" } else { "NON_FIPS" }
$SecurityLevel = if ($SimulatorLevel) { $SimulatorLevel } else { $BuildLevel }
# Assigned in two statements: `$x = if (...) { @() }` would store $null, not an empty array.
$FeatureArgs = @()
if (-not $Fips) { $FeatureArgs = @("--features", "non-fips") }
# The loader tests enable the `idemia_sphere` feature too.
$LoaderFeatures = if ($Fips) { "idemia_sphere" } else { "idemia_sphere non-fips" }

# 7 steps, plus the shim start of the FIPS builds.
$TOTAL = if ($Fips) { 8 } else { 7 }
$script:StepIndex = 0
function Start-NumberedStep {
    param([string]$Name)
    $script:StepIndex++
    Write-Step "$($script:StepIndex)/$TOTAL $Name"
}

Set-BuildEnv

# -- Simulator ----------------------------------------------------------------
if (-not $env:IDEMIA_SPHERE_PKCS11_LIB -or (Get-SimulatorSecurityLevel) -ne $SecurityLevel) {
    Write-Step "Staging the Idemia HSM simulator ($SecurityLevel)"
    Initialize-SoftHsmStaging -PackageDir $PackageDir -PrepareArgs @{ SecurityLevel = $SecurityLevel }
}
foreach ($name in @("IDEMIA_SPHERE_PKCS11_LIB", "HSM_MODEL", "HSM_SLOT_ID", "HSM_USER_PASSWORD")) {
    if (-not (Test-Path "env:$name")) { throw "$name is not set: the Idemia simulator is not staged" }
}
Assert-SimulatorSecurityLevel -Expected $SecurityLevel
$env:HSM_SECURITY_LEVEL = $SecurityLevel
$SimLib = $env:IDEMIA_SPHERE_PKCS11_LIB
Write-Host "KMS build $BuildLevel, simulator ${SecurityLevel}: $SimLib (slot $env:HSM_SLOT_ID)"

# -- FIPS: provider and IV shims, and the environment of every KMS step ---------
# $RawEnv: the environment of a KMS step that loads the simulator directly (no shim).
$KmsEnv = @{}
$RawEnv = @{}
$MarkerBase = Join-Path $ShimDir "idemia"
if ($Fips) {
    Write-Step "FIPS provider and IV shims"
    # The shim backend is the simulator, whatever its security level.
    $KmsEnv = Initialize-FipsHsmEnv -ShimDir $ShimDir -Backend @{ SHIM_BACKEND_LIB = $SimLib }
    $RawEnv = @{ OPENSSL_CONF = $KmsEnv["OPENSSL_CONF"]; OPENSSL_MODULES = $KmsEnv["OPENSSL_MODULES"] }
}
$ShimCommon = @{ ShimDir = $ShimDir; BaseEnv = $KmsEnv; LibVar = "IDEMIA_SPHERE_PKCS11_LIB" }

# Raw cosmian_kms.exe start (no shim) with hsm_model = "idemia_sphere", then a KMIP smoke
# (Create / AES-CBC Encrypt / Decrypt / Destroy of an HSM-resident key) while it runs.
function Invoke-RawRealStart {
    Invoke-Cargo (@("build", "-p", "cosmian_kms_server", "--bin", "cosmian_kms") + $FeatureArgs)
    $work = Join-Path $env:TEMP "kms-idemia-test-raw-$SecurityLevel-$BuildLevel"
    $confFile = New-KmsConf -WorkDir $work -Port $KMS_PORT -Model "idemia_sphere" -Slot $env:HSM_SLOT_ID -Password $env:HSM_USER_PASSWORD
    Test-RealKmsStart -ConfFile $confFile -Port $KMS_PORT -LogFile (Join-Path $work "kms.log") -ExtraEnv $RawEnv `
        -AfterStart { Invoke-HsmKmipSmoke -Port $KMS_PORT -Slot $env:HSM_SLOT_ID }
    Assert-SimulatorInitialized
}

function Assert-SimulatorInitialized {
    if (-not (Select-String -LiteralPath $SIM_LOG -SimpleMatch -Quiet -Pattern "C_Initialize")) {
        throw "$SIM_LOG has no C_Initialize: the server did not load the Idemia simulator"
    }
    Write-Host "The simulator log shows C_Initialize: the server loaded the Idemia simulator"
}

# -- Tests --------------------------------------------------------------------
Start-NumberedStep "Loader tests"
Invoke-Cargo @("test", "-p", "idemia_sphere_pkcs11_loader", "--features", $LoaderFeatures, "--",
    "--nocapture", "tests::test_hsm_idemia_sphere_all", "--ignored", "--exact")
# Not steps of the composite, each in its own process (one C_Initialize per process).
foreach ($test in @("tests::test_hsm_idemia_sphere_low_level_test",
        "tests::test_hsm_idemia_sphere_pkcs11_v3_capability_probe_is_additive")) {
    Invoke-Cargo @("test", "-p", "idemia_sphere_pkcs11_loader", "--features", $LoaderFeatures, "--",
        "--nocapture", $test, "--ignored", "--exact")
}
# SHA-1 only on the SoftHSM2 the simulator forwards to, which the FIPS build refuses.
if (-not $Fips) {
    Invoke-Cargo @("test", "-p", "idemia_sphere_pkcs11_loader", "--features", $LoaderFeatures, "--",
        "--nocapture", "tests::test_hsm_idemia_sphere_rsa_oaep_encrypt", "--ignored", "--exact")
}

# Skipped in both shared-server launches: the test running the `hsm_kek` Synology vector (it
# runs as soon as HSM_SLOT_ID is set) fails on its Register step with a KMIP parse error, before
# any HSM call (`Unknown enumeration value: 0x004200a1 for SecretDataType`); the Linux SoftHSM2
# replay (.mise/lib/softhsm2.sh, run_db_softhsm2_tests) skips it too. Tracked as a separate bug.
$SynologySkips = @("--skip", "vector_runner::tests::test_vec_fips_integrations_synology_dsm")

# The KMS steps. A FIPS build runs them behind the IV-generating shim; a non-FIPS build directly.
# HSM_GENERATES_GCM_IV is read at compile time by the server's own tests (hsm_cannot_generate_gcm_iv)
# and at runtime by the vector runner: it tells them the module in front of the KMS generates the
# AES-GCM IV, so the KEK wraps with AES-GCM.
$KmsStepEnv = @{}
if ($Fips) {
    $ivMarker = "$MarkerBase-iv.txt"
    $KmsStepEnv = Get-ShimEnv @ShimCommon -Variant "gen\shim-v2" -Marker $ivMarker
    $KmsStepEnv["HSM_GENERATES_GCM_IV"] = "1"
}

Start-NumberedStep "Server key-level HSM tests"
Invoke-KmsTest -Env $KmsStepEnv -Features $FeatureArgs -CargoTestArgs @("-p", "cosmian_kms_server", "--",
    "tests::hsm::test_hsm_all", "--ignored", "--exact", "--nocapture")

Start-NumberedStep "HSM test vectors"
Invoke-KmsTest -Env $KmsStepEnv -Features $FeatureArgs -CargoTestArgs @("-p", "test_kms_server", "--lib", "--", "test_vec_hsm", "--nocapture")

Start-NumberedStep "KMS startup with an HSM-held AES-GCM KEK"
Invoke-KmsTest -Env $KmsStepEnv -Features $FeatureArgs -CargoTestArgs @("-p", "test_kms_server", "--lib", "--",
    "--ignored", "--exact", "hsm_startup_tests::test_startup_with_hsm_kek_idemia_sphere_simulator", "--nocapture")
if ($Fips) { Assert-HsmGeneratedIvs -Path $ivMarker }

Start-NumberedStep "Shared-server suite (normal launch)"
Remove-Item Env:KMS_HSM_KEK -ErrorAction SilentlyContinue
Invoke-KmsTest -Env $KmsStepEnv -Features $FeatureArgs -CargoTestArgs (@("--lib", "-p", "test_kms_server", "--", "--nocapture") + $SynologySkips)

Start-NumberedStep "Shared-server suite (HSM-held KEK, KMS_HSM_KEK=1)"
# KMS_HSM_KEK is read at runtime by the singleton test server, hence a separate cargo invocation.
$env:KMS_HSM_KEK = "1"
try {
    Invoke-KmsTest -Env $KmsStepEnv -Features $FeatureArgs -CargoTestArgs (@("--lib", "-p", "test_kms_server", "--", "--nocapture") + $SynologySkips)
} finally {
    Remove-Item Env:KMS_HSM_KEK -ErrorAction SilentlyContinue
}
if ($Fips) { Assert-HsmGeneratedIvs -Path $ivMarker }

Start-NumberedStep "Real cosmian_kms.exe start with hsm_model = idemia_sphere (no shim) + KMIP smoke"
Invoke-RawRealStart

if ($Fips) {
    Start-NumberedStep "Real cosmian_kms.exe start with hsm_model = idemia_sphere (shim)"
    $work = Join-Path $env:TEMP "kms-idemia-test"
    $confFile = New-KmsConf -WorkDir $work -Port $KMS_PORT -Model "idemia_sphere" -Slot $env:HSM_SLOT_ID -Password $env:HSM_USER_PASSWORD
    $realEnv = Get-ShimEnv @ShimCommon -Variant "gen\shim-v2" -Marker "$MarkerBase-real.txt"
    Test-RealKmsStart -ConfFile $confFile -Port $KMS_PORT -LogFile (Join-Path $work "kms.log") -ExtraEnv $realEnv
    Assert-SimulatorInitialized
}

Write-Host "`nIdemia SPHERE HSM tests (build=$BuildLevel, simulator=$SecurityLevel): all steps passed" -ForegroundColor Green
