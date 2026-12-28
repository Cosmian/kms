#!/usr/bin/env bash
# Runs INSIDE the Linux container of test_pam_pkcs11.sh (issue #848); never run it on the host.
#
# Configures PAM for a smart-card style login (pam_pkcs11 -> libcosmian_pkcs11 -> KMS) and runs
# `pamtester` against it. pamtester loads pam_pkcs11 and libcosmian_pkcs11 in its own process and
# never forks: libcosmian_pkcs11 does not survive fork() (#1583).
# pamtester runs under gdb: a crash prints the backtrace and exits 128+signal (139 for SIGSEGV, #1786);
# otherwise the exit status is pamtester's.
#
# Usage: pam_pkcs11_run.sh setup <user>... | map <common-name> <user> | trust <name> <cert.pem> | auth <user> [faketime-offset]
# Environment (set by test_pam_pkcs11.sh):
#   WORK_DIR      mounted work directory (ckms-pam.toml)
#   PKCS11_LIB    libcosmian_pkcs11.so built for this container
#   PAM_TAG       KMS tag of the certificates and keys of the logins
set -euo pipefail

pam_dir=/work/pam
service=kms-pkcs11-test

case "${1:-}" in
  setup)
    shift
    mkdir -p "${pam_dir}/cacerts" "${pam_dir}/crls"
    for user in "$@"; do
      id "${user}" >/dev/null 2>&1 || useradd --no-create-home --shell /usr/sbin/nologin "${user}"
    done
    : >"${pam_dir}/subject_mapping"
    # The token is the KMS: it holds every certificate and private key, so no PIN is asked
    # (the module advertises CKF_PROTECTED_AUTHENTICATION_PATH). The certificate subject selects
    # the login (`subject` mapper: strict mapping file), the chain must verify against ca_dir and the module must sign a
    # random challenge with the private key behind the certificate (`signature`).
    cat >"${pam_dir}/pam_pkcs11.conf" <<CONF
pam_pkcs11 {
  nullok = false;
  debug = true;
  use_first_pass = false;
  try_first_pass = false;
  use_authtok = false;
  card_only = true;
  wait_for_card = false;
  use_pkcs11_module = cosmian;
  pkcs11_module cosmian {
    module = ${PKCS11_LIB};
    description = "Cosmian KMS PKCS#11 module";
    slot_num = 0;
    support_threads = false;
    ca_dir = ${pam_dir}/cacerts;
    crl_dir = ${pam_dir}/crls;
    crl_policy = none;
    cert_policy = ca, signature;
  }
  use_mappers = subject;
  mapper_search_path = /usr/lib/$(gcc -dumpmachine)/pam_pkcs11;
  mapper subject {
    debug = true;
    module = internal;
    ignorecase = false;
    mapfile = file://${pam_dir}/subject_mapping;
  }
}
CONF
    echo "auth required pam_pkcs11.so config_file=${pam_dir}/pam_pkcs11.conf" >"/etc/pam.d/${service}"
    # Library symbols load only after a crash, so a normal run does not parse the debug build of
    # libcosmian_pkcs11; ASLR stays on (as without gdb, and Docker's seccomp refuses personality()).
    cat >"${pam_dir}/backtrace.gdb" <<'GDB'
set auto-solib-add off
set disable-randomization off
set print thread-events off
set pagination off
run
if !$_isvoid($_exitcode)
  quit $_exitcode
end
sharedlibrary
bt
thread apply all bt
quit 128 + $_siginfo.si_signo
GDB
    ;;
  map)
    echo "/CN=$2/O=Cosmian -> $3" >>"${pam_dir}/subject_mapping"
    ;;
  trust)
    cp "$3" "${pam_dir}/cacerts/$2.pem"
    openssl rehash "${pam_dir}/cacerts" >/dev/null
    ;;
  auth)
    user="$2"
    cmd=(gdb -q -nx -batch -x "${pam_dir}/backtrace.gdb" --args pamtester -v "${service}" "${user}" authenticate)
    if [ -n "${3:-}" ]; then cmd=(faketime "$3" "${cmd[@]}"); fi
    # The module exposes the certificates tagged $PAM_TAG (it reads this tag from the variable of the GnuPG smartcard).
    CKMS_CONF="${WORK_DIR}/ckms-pam.toml" COSMIAN_PKCS11_GNUPG_KEY_TAG="${PAM_TAG}" COSMIAN_PKCS11_LOGGING_LEVEL=warn "${cmd[@]}"
    ;;
  *)
    echo "usage: $0 setup <user>... | map <common-name> <user> | trust <name> <cert.pem> | auth <user> [faketime-offset]" >&2
    exit 2
    ;;
esac
