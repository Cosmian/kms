# ============================================================================
# hsm_common.ps1 -- helpers shared by test_hsm_idemia.ps1 and test_hsm_other.ps1.
#
# Dot-source it:  . (Join-Path $PSScriptRoot "hsm_common.ps1")
# Expects $RepoRoot to be set by the caller; shared helpers live in common.ps1.
# Runs under Windows PowerShell 5.1 and PowerShell 7.
#
# FIPS variant. The KMS then loads the OpenSSL FIPS provider (fips.dll, built by
# .mise\scripts\windows\prepare_windows_fips_provider.ps1) through OPENSSL_CONF /
# OPENSSL_MODULES. Those variables must NOT be set for the loader tests (they use a plain
# OpenSSL) and are therefore handed only to the KMS steps, with Invoke-WithEnv.
# An OpenSSL-based PKCS#11 backend (SoftHSM2, also behind the Idemia simulator) running in the
# same process may load that same fips.dll twice and fail (SoftHSM2 answers CKR_PIN_INCORRECT),
# so the shim-based KMS steps set SHIM_BACKEND_ISOLATE_OPENSSL (see
# .mise\scripts\test\hsm\pkcs11_fips_iv_shim.c). The "raw" steps of test_hsm_idemia.ps1 give the
# KMS only Get-FipsOpenSslEnv and load the simulator directly, as a production deployment does.
# ============================================================================

. (Join-Path $PSScriptRoot "common.ps1")

# A previous CI step may have exported the FIPS configuration to every later step: drop it, the
# KMS steps get it explicitly (Invoke-WithEnv), the loader tests and builds must not see it.
Remove-Item Env:OPENSSL_CONF -ErrorAction SilentlyContinue
Remove-Item Env:OPENSSL_MODULES -ErrorAction SilentlyContinue

# Build the IV shim variants shim-v2, shim-v3 and shim-v3-stubs into <OutDir>\gen (a module that
# generates the GCM IV and refuses a caller IV: FIPS behaviour) and <OutDir>\accept (a module
# that accepts the caller's IV: non-FIPS behaviour, -DACCEPT_CALLER_IV).
# gcc (mingw) is preferred; MSVC (cl through vcvars64.bat) is the fallback.
function New-IvShims {
    param([string]$OutDir)
    $source = Join-Path $RepoRoot ".mise\scripts\test\hsm\pkcs11_fips_iv_shim.c"
    $variants = [ordered]@{
        "shim-v2"       = @()
        "shim-v3"       = @("V3_MESSAGE")
        "shim-v3-stubs" = @("V3_MESSAGE", "MESSAGE_INIT_NOT_SUPPORTED")
    }
    $gcc = Get-Command gcc -ErrorAction SilentlyContinue
    foreach ($policy in @("gen", "accept")) {
        $dir = Join-Path $OutDir $policy
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $policyDefines = if ($policy -eq "accept") { @("ACCEPT_CALLER_IV") } else { @() }
        foreach ($name in $variants.Keys) {
            $out = Join-Path $dir "$name.dll"
            $defines = @($variants[$name]) + $policyDefines
            if ($gcc) {
                $gccArgs = @("-shared", "-O2", "-Wall", "-Wextra", "-Wno-cast-function-type") +
                    ($defines | ForEach-Object { "-D$_" }) + @("-o", $out, $source, "-lbcrypt")
                & $gcc.Source @gccArgs
                if ($LASTEXITCODE -ne 0) { throw "gcc failed building $policy\$name" }
            } else {
                $clDefines = ($defines | ForEach-Object { "/D$_" }) -join " "
                $objDir = Join-Path $dir "obj-$name"
                New-Item -ItemType Directory -Force -Path $objDir | Out-Null
                Invoke-InVsEnv "cl /nologo /LD /O2 $clDefines /Fo`"$objDir\\`" /Fe`"$out`" `"$source`" bcrypt.lib"
            }
        }
    }
}

# The IV shim writes its calls to the file named by FIPS_IV_SHIM_MARKER. The KMS in FIPS mode must
# only ever hand the module an all-zero GCM IV buffer and receive a generated IV back.
function Assert-ShimMarker {
    param([string]$Path, [string[]]$Require, [string[]]$Forbid = @())
    if (-not (Test-Path -LiteralPath $Path)) { throw "the IV shim wrote no marker file ($Path): the HSM was not reached through the shim" }
    $lines = @(Get-Content -LiteralPath $Path)
    foreach ($needle in $Require) {
        if (-not ($lines -contains $needle)) { throw "shim marker $Path lacks '$needle'" }
    }
    foreach ($needle in $Forbid) {
        if ($lines -contains $needle) { throw "shim marker $Path contains forbidden '$needle'" }
    }
    $summary = ($lines | Group-Object | ForEach-Object { "$($_.Count) x $($_.Name)" }) -join "; "
    Write-Host "Shim marker OK: $summary"
}

# FIPS variant: every GCM encryption init handed a zero IV buffer and the shim generated each IV.
function Assert-HsmGeneratedIvs {
    param([string]$Path)
    Assert-ShimMarker -Path $Path -Require @("gcm-iv-zero", "gcm-iv-generated") -Forbid @("gcm-iv-nonzero", "gcm-iv-invalid")
    $lines = @(Get-Content -LiteralPath $Path)
    $zero = @($lines | Where-Object { $_ -eq "gcm-iv-zero" }).Count
    $generated = @($lines | Where-Object { $_ -eq "gcm-iv-generated" }).Count
    if ($zero -ne $generated) { throw "$zero zero-IV GCM inits but $generated generated IVs in $Path" }
}

# Start a real cosmian_kms.exe with the given TOML, wait for GET /version, run $AfterStart (e.g. a
# KMIP smoke) while the server is still up, then stop it.
function Test-RealKmsStart {
    param(
        [string]$ConfFile,
        [int]$Port,
        [string]$LogFile,
        [hashtable]$ExtraEnv = @{},
        [scriptblock]$AfterStart = $null
    )
    $kmsExe = Join-Path $RepoRoot "target\debug\cosmian_kms.exe"
    if (-not (Test-Path $kmsExe)) { throw "KMS binary not found at $kmsExe" }
    Invoke-WithEnv $ExtraEnv {
        $kms = Start-Process -FilePath $kmsExe -ArgumentList "-c", $ConfFile -PassThru -NoNewWindow `
            -RedirectStandardOutput $LogFile -RedirectStandardError "$LogFile.err"
        try {
            try {
                $resp = Wait-ForHttp "http://127.0.0.1:$Port/version" 60 $kms
            } catch {
                if (Test-Path "$LogFile.err") { Get-Content "$LogFile.err" | Select-Object -First 40 | Write-Host }
                throw "cosmian_kms.exe did not answer on http://127.0.0.1:$Port/version: $_"
            }
            Write-Host "GET /version -> 200: $($resp.Content)"
            if ($null -ne $AfterStart) {
                try {
                    & $AfterStart
                } catch {
                    foreach ($log in @($LogFile, "$LogFile.err")) {
                        if (Test-Path $log) { Get-Content $log | Select-Object -Last 40 | Write-Host }
                    }
                    throw "cosmian_kms.exe started on port $Port but the post-start check failed: $_"
                }
            }
        } finally {
            if (-not $kms.HasExited) {
                Stop-Process -Id $kms.Id -Force -ErrorAction SilentlyContinue
                $kms.WaitForExit(5000) | Out-Null
            }
        }
    }
}

# POST one KMIP 2.1 JSON TTLV request to a running KMS; an HTTP error is rethrown with its body.
function Invoke-KmipJson {
    param([int]$Port, [string]$Operation, [string]$Body)
    try {
        return Invoke-RestMethod -Uri "http://127.0.0.1:$Port/kmip/2_1" -Method Post `
            -ContentType "application/json" -Body $Body -TimeoutSec 60
    } catch {
        $detail = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $_.ErrorDetails.Message } else { $_.Exception.Message }
        throw "KMIP $Operation failed: $detail"
    }
}

# Value of the first ByteString TTLV item tagged $Tag in a parsed JSON TTLV response, or $null.
function Find-TtlvByteString {
    param($Node, [string]$Tag)
    if ($null -eq $Node) { return $null }
    if ($Node -is [System.Array]) {
        foreach ($child in $Node) {
            $found = Find-TtlvByteString -Node $child -Tag $Tag
            if ($null -ne $found) { return $found }
        }
        return $null
    }
    if ($Node -isnot [System.Management.Automation.PSCustomObject]) { return $null }
    $props = @($Node.PSObject.Properties.Name)
    if (($props -contains "tag") -and ($props -contains "type") -and $Node.tag -eq $Tag -and $Node.type -eq "ByteString") {
        return [string]$Node.value
    }
    if ($props -contains "value") { return Find-TtlvByteString -Node $Node.value -Tag $Tag }
    return $null
}

# KMIP smoke against a running KMS whose HSM is on slot $Slot: Create an HSM-resident AES-256 key,
# Encrypt / Decrypt with AES-CBC (FIPS-approved without an HSM-generated IV), check the plaintext,
# Destroy the key. The requests are those of the resident_aes256_encrypt_cbc HSM test vector,
# with a fresh key id.
function Invoke-HsmKmipSmoke {
    param([int]$Port, [string]$Slot)
    $dir = Join-Path $RepoRoot "test_data\vectors\hsm\resident_aes256_encrypt_cbc"
    $id = "smoke_$([guid]::NewGuid().ToString('N'))"
    $uid = "hsm::${Slot}::$id"
    $plaintext = "48656C6C6F20576F726C642066726F6D20484D53207465737421"
    $requests = @{}
    foreach ($step in @("step1_create_key", "step2_encrypt", "step3_decrypt", "step4_destroy")) {
        $raw = Get-Content -Raw -LiteralPath (Join-Path $dir "$step.json")
        $requests[$step] = $raw.Replace('{{$HSM_SLOT_ID}}', $Slot).Replace("vec_aes256_cbc", $id)
    }
    $created = $false
    $failure = $null
    try {
        Invoke-KmipJson -Port $Port -Operation "Create" -Body $requests["step1_create_key"] | Out-Null
        $created = $true
        Write-Host "KMIP Create -> $uid"
        $encrypted = Invoke-KmipJson -Port $Port -Operation "Encrypt" -Body $requests["step2_encrypt"]
        $ciphertext = Find-TtlvByteString -Node $encrypted -Tag "Data"
        $nonce = Find-TtlvByteString -Node $encrypted -Tag "IVCounterNonce"
        if (-not $ciphertext -or -not $nonce) {
            throw "the Encrypt response lacks Data or IVCounterNonce: $($encrypted | ConvertTo-Json -Depth 20 -Compress)"
        }
        Write-Host "KMIP Encrypt (AES-256-CBC) -> $($ciphertext.Length / 2) bytes, IV $nonce"
        $decryptBody = $requests["step3_decrypt"].Replace("{{ciphertext}}", $ciphertext).Replace("{{nonce}}", $nonce)
        $decrypted = Invoke-KmipJson -Port $Port -Operation "Decrypt" -Body $decryptBody
        $recovered = Find-TtlvByteString -Node $decrypted -Tag "Data"
        if ($recovered -ne $plaintext) { throw "Decrypt returned '$recovered', expected '$plaintext'" }
        Write-Host "KMIP Decrypt -> $recovered (expected plaintext)"
    } catch {
        $failure = $_
    }
    if ($created) {
        try {
            Invoke-KmipJson -Port $Port -Operation "Destroy" -Body $requests["step4_destroy"] | Out-Null
            Write-Host "KMIP Destroy -> $uid"
        } catch {
            if ($null -eq $failure) { $failure = $_ } else { Write-Host "cleanup: $_" }
        }
    }
    if ($null -ne $failure) { throw $failure }
}

# Write a minimal KMS TOML (SQLite, plain HTTP on 127.0.0.1) for a real-binary start.
function New-KmsConf {
    param([string]$WorkDir, [int]$Port, [string]$Model, [string]$Slot, [string]$Password)
    if (Test-Path $WorkDir) { Remove-Item -Recurse -Force $WorkDir }
    $sqlitePath = Join-Path $WorkDir "data"
    New-Item -ItemType Directory -Force -Path $sqlitePath | Out-Null
    # Top-level keys must precede the tables. Backslashes are doubled for TOML string escaping.
    $escapedSqlite = $sqlitePath -replace '\\', '\\\\'
    $confFile = Join-Path $WorkDir "kms.toml"
    @"
hsm_model = "$Model"
hsm_admin = ["admin"]
hsm_slot = [$Slot]
hsm_password = ["$Password"]

[db]
database_type = "sqlite"
sqlite_path = "$escapedSqlite"

[http]
port = $Port
hostname = "127.0.0.1"
"@ | Set-Content -Path $confFile -Encoding ASCII
    return $confFile
}

# SECURITY_LEVEL of the staged Idemia simulator cfg, or $null when it is not staged.
function Get-SimulatorSecurityLevel {
    $cfg = "C:\Idemia_HSM_Simulator\rooky-simulator.cfg"
    if (-not (Test-Path -LiteralPath $cfg)) { return $null }
    $line = Select-String -LiteralPath $cfg -Pattern '^\s*SECURITY_LEVEL\s*=\s*(\S+)' | Select-Object -First 1
    if (-not $line) { return $null }
    return $line.Matches[0].Groups[1].Value
}

# The Idemia simulator cfg is fixed at staging time: the variant must match it.
function Assert-SimulatorSecurityLevel {
    param([string]$Expected)
    $actual = Get-SimulatorSecurityLevel
    if (-not $actual) { throw "no SECURITY_LEVEL in C:\Idemia_HSM_Simulator\rooky-simulator.cfg" }
    if ($actual -ne $Expected) {
        throw "the staged simulator runs SECURITY_LEVEL=$actual but this run needs ${Expected}: re-stage it with prepare_idemia_hsm.ps1 -SecurityLevel $Expected"
    }
}

# Build the OpenSSL FIPS provider if needed and return the environment a FIPS KMS needs to load
# it (OPENSSL_CONF / OPENSSL_MODULES), with no shim variable: a KMS step given only this reaches
# its PKCS#11 library directly, as in production.
function Get-FipsOpenSslEnv {
    & (Join-Path $RepoRoot ".mise\scripts\windows\prepare_windows_fips_provider.ps1") | Out-Null
    $fipsEnv = Read-DotEnv (Join-Path $RepoRoot ".openssl-fips\env")
    return @{
        OPENSSL_CONF    = $fipsEnv["OPENSSL_CONF"]
        OPENSSL_MODULES = $fipsEnv["OPENSSL_MODULES"]
    }
}

# FIPS variant of the HSM tests: build the OpenSSL FIPS provider, the IV shims, and return the
# environment every KMS step needs (OPENSSL_CONF / OPENSSL_MODULES for the KMS, plus the shim's
# own backend: SHIM_BACKEND_ISOLATE_OPENSSL keeps an OpenSSL-based PKCS#11 backend from loading
# the same fips.dll twice). $Backend is merged in, e.g. @{ SHIM_BACKEND_LIB = <backend dll> }.
function Initialize-FipsHsmEnv {
    param([string]$ShimDir, [hashtable]$Backend)
    $base = Get-FipsOpenSslEnv
    New-IvShims -OutDir $ShimDir | Out-Null
    $base["SHIM_BACKEND_ISOLATE_OPENSSL"] = "1"
    foreach ($name in $Backend.Keys) { $base[$name] = $Backend[$name] }
    return $base
}

# Environment of a KMS step behind an IV shim variant (<ShimDir>\<Variant>.dll). $Marker
# receives the shim's call log and is deleted first. $LibVar names the variable through which
# the KMS finds its PKCS#11 library (IDEMIA_SPHERE_PKCS11_LIB or OTHER_HSM_PKCS11_LIB).
function Get-ShimEnv {
    param([string]$ShimDir, [hashtable]$BaseEnv, [string]$LibVar, [string]$Variant, [string]$Marker)
    if (Test-Path -LiteralPath $Marker) { Remove-Item -LiteralPath $Marker -Force }
    $vars = $BaseEnv.Clone()
    $vars[$LibVar] = Join-Path $ShimDir "$Variant.dll"
    $vars["FIPS_IV_SHIM_MARKER"] = $Marker
    return $vars
}

# Stage the Idemia simulator / SoftHSM2 with prepare_idemia_hsm.ps1 and export its environment.
# $PrepareArgs are extra parameters of the script (e.g. SecurityLevel).
function Initialize-SoftHsmStaging {
    param([string]$PackageDir, [hashtable]$PrepareArgs = @{})
    $prepare = Join-Path $RepoRoot ".github\reusable_scripts\prepare_idemia_hsm.ps1"
    $scriptArgs = $PrepareArgs.Clone()
    if ($PackageDir) { $scriptArgs["PackageDir"] = $PackageDir }
    & $prepare @scriptArgs
    Import-DotEnv (Join-Path $RepoRoot ".idemia-sim\env")
    if ($env:IDEMIA_SOFTHSM_BIN) { $env:PATH = "$env:IDEMIA_SOFTHSM_BIN;$env:PATH" }
}

# cargo test with extra environment variables. $Features are cargo arguments
# (e.g. @("--features", "non-fips")), placed right after `cargo test`; $CargoTestArgs follow.
function Invoke-KmsTest {
    param([string[]]$Features = @(), [string[]]$CargoTestArgs, [hashtable]$Env = @{})
    Invoke-WithEnv $Env { Invoke-Cargo (@("test") + $Features + $CargoTestArgs) }
}
