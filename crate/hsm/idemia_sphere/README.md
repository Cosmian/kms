# Idemia SPHERE

PKCS#11 loader for the Idemia SPHERE HSM (`hsm_model = "idemia_sphere"`).

It is tested against the Idemia HSM Simulator, a Windows-only PKCS#11 DLL (`librooky-simulator.dll`) that
forwards every call to a SoftHSM2 backend in `NON_FIPS` mode, hence the SoftHSM2 capability profile.

The PKCS#11 library path defaults, on Windows, to `C:\Idemia_HSM_Simulator\librooky-simulator.dll` and is
overridden by the `IDEMIA_SPHERE_PKCS11_LIB` environment variable (mandatory on Linux and macOS).

## Real HSM (Linux, OpenVPN)

The real SPHERE HSM (hosted on IDEMIA's vSphere) is reached through the Cosmian OpenVPN: IDEMIA whitelists
the VPN egress IP. Environment variables / CI secrets:

| Name | Meaning |
|---|---|
| `IDEMIA_SPHERE_HOST` | HSM IP (given by IDEMIA) |
| `IDEMIA_SPHERE_PORT` | HSM TCP port |
| `IDEMIA_SPHERE_SLOT_ID` | test slot id |
| `IDEMIA_SPHERE_PASSWORD` | user PIN |
| `OVPN_CONF` | Cosmian OpenVPN profile (shared with Crypt2Pay) |

Locally they are read from `~/.cosmian/idemia_sphere.sh`. Run:

```bash
mise run test:hsm:idemia-sphere
```

`.github/reusable_scripts/prepare_idemia_sphere.sh` starts the tunnel with a route to the HSM and installs the
vendor client from `hsm-idemia-sphere.tar.gz` under `/opt/idemia_sphere` (`lib/libidemia_sphere_pkcs11.so`,
optional `etc/*` with `@IDEMIA_SPHERE_HOST@` / `@IDEMIA_SPHERE_PORT@` placeholders). The task skips when the
variables are unset, and fails under `CI=true` (a missing secret).

## Running the tests (simulator)

Stage the simulator and a token with `.github/reusable_scripts/prepare_idemia_hsm.ps1`, which writes the
variables to `.idemia-sim\env`, then (PowerShell, `HSM_SLOT_ID` is in that file):

```powershell
$env:PATH = "C:\SoftHSMv2\bin;$env:PATH"
cargo test -p idemia_sphere_pkcs11_loader --features "idemia_sphere non-fips" -- --nocapture --ignored --exact tests::test_hsm_idemia_sphere_all
```

Run the tests one at a time (`--exact`): the simulator DLL does not survive several concurrent
`C_Initialize` / `C_Finalize` cycles in one process.

The whole Windows suite (loader, server, vectors, KEK startup, shared server, real binary) is
`.mise/scripts/windows/test_hsm_idemia.ps1`. See `documentation/docs/hsm_support/idemia_sphere.md`.
