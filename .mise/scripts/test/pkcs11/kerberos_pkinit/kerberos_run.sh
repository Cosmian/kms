#!/usr/bin/env bash
# Runs INSIDE the Linux container of test_kerberos_pkinit.sh (issue #847); never run it on the host.
#
# Sets up an MIT Kerberos realm whose KDC accepts PKINIT, then runs `kinit` with the user identity
# `PKCS11:module_name=libcosmian_pkcs11.so`: the user's certificate and private key stay in the KMS.
# kinit loads the PKINIT plugin and libcosmian_pkcs11 in its own process and never forks:
# libcosmian_pkcs11 does not survive fork() (#1583).
#
# Usage: kerberos_run.sh setup <principal>... | trust anchors|client-anchors <name> <cert.pem> | map <common-name> <principal>
#                        | start | kinit <principal> [kms-tag] | klist <principal> | kdclog [lines]
# Environment (set by test_kerberos_pkinit.sh):
#   WORK_DIR      mounted work directory (ckms-kerberos.toml)
#   PKCS11_LIB    libcosmian_pkcs11.so built for this container
set -euo pipefail

realm=PKINIT.TEST
dir=/etc/krb5-test # container-local: the KDC database must not live on a bind mount
client_conf="${dir}/client.conf"
export KRB5_CONFIG="${dir}/krb5.conf" KRB5_KDC_PROFILE="${dir}/kdc.conf"

case "${1:-}" in
  setup)
    shift
    mkdir -p "${dir}/anchors" "${dir}/client-anchors" /var/lib/krb5-test
    # Two views of one realm: the KDC must not read the anchors of the client (krb5.conf is shared by
    # both libraries), or it would trust every certificate that kinit trusts.
    cat >"${KRB5_CONFIG}" <<CONF
[libdefaults]
  default_realm = ${realm}
  dns_lookup_kdc = false
  dns_lookup_realm = false
  rdns = false
[realms]
  ${realm} = {
    kdc = 127.0.0.1:8800
  }
CONF
    cat "${KRB5_CONFIG}" >"${client_conf}"
    sed -i "s|kdc = 127.0.0.1:8800|&\n    pkinit_anchors = DIR:${dir}/client-anchors|" "${client_conf}"
    # PKINIT only: the certificate EKU of the users is the generic TLS clientAuth one.
    cat >"${KRB5_KDC_PROFILE}" <<CONF
[kdcdefaults]
  kdc_listen = 8800
  kdc_tcp_listen = 8800
[realms]
  ${realm} = {
    database_name = /var/lib/krb5-test/principal
    key_stash_file = /var/lib/krb5-test/stash
    acl_file = ${dir}/kadm5.acl
    pkinit_identity = FILE:${dir}/kdc.crt,${dir}/kdc.key
    pkinit_anchors = DIR:${dir}/anchors
    pkinit_eku_checking = none
  }
[logging]
  kdc = FILE:${dir}/kdc.log
CONF
    : >"${dir}/kadm5.acl"
    # The KDC's own certificate: signed by a test CA, EKU id-pkinit-KPKdc, SAN krbtgt/<realm>.
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Test CA" -keyout "${dir}/ca.key" -out "${dir}/ca.crt" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -subj "/CN=kdc" -keyout "${dir}/kdc.key" -out "${dir}/kdc.csr" 2>/dev/null
    cat >"${dir}/kdc.ext" <<CONF
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=1.3.6.1.5.2.3.5
subjectAltName=otherName:1.3.6.1.5.2.2;SEQUENCE:kdc_princ_name
[kdc_princ_name]
realm=EXP:0,GeneralString:${realm}
princ_name=EXP:1,SEQUENCE:kdc_principal_seq
[kdc_principal_seq]
name_type=EXP:0,INTEGER:1
name_string=EXP:1,SEQUENCE:kdc_principals
[kdc_principals]
princ1=GeneralString:krbtgt
princ2=GeneralString:${realm}
CONF
    # Each side needs the CA of the KDC's certificate: kinit to verify the reply, the KDC to verify its own certificate.
    cp "${dir}/ca.crt" "${dir}/client-anchors/ca.pem"
    cp "${dir}/ca.crt" "${dir}/anchors/ca.pem"
    openssl x509 -req -in "${dir}/kdc.csr" -CA "${dir}/ca.crt" -CAkey "${dir}/ca.key" -CAcreateserial \
      -days 2 -extfile "${dir}/kdc.ext" -out "${dir}/kdc.crt" 2>/dev/null
    # The master key stash is a plain file next to the database: nothing in MIT krb5 can ask a KMIP
    # server or a PKCS#11 token for it.
    kdb5_util create -s -P master-password -r "${realm}" >/dev/null
    for user in "$@"; do
      # Random key nobody knows (the KDC needs one to select the encryption type): no password login,
      # a ticket can only be obtained with PKINIT.
      kadmin.local -q "addprinc -randkey +requires_preauth ${user}@${realm}" >/dev/null
    done
    ;;
  trust) # kdc: who the KDC accepts as a user; client: what kinit accepts as its own and the KDC's certificate
    cp "$4" "${dir}/$2/$3.pem"
    openssl rehash "${dir}/$2" >/dev/null
    ;;
  map)
    # The KDC's `dbmatch` certauth module authorizes a certificate whose subject matches this string.
    kadmin.local -q "setstr $3@${realm} pkinit_cert_match <SUBJECT>(^|,)CN=$2(,|\$)" >/dev/null
    ;;
  start)
    nohup krb5kdc -n >"${dir}/kdc.stdout" 2>&1 &
    echo $! >"${dir}/kdc.pid"
    for _ in $(seq 20); do
      (echo >/dev/tcp/127.0.0.1/8800) 2>/dev/null && exit 0
      sleep 0.5
    done
    echo "ERROR: the KDC did not start" >&2
    exit 1
    ;;
  kinit)
    # </dev/null: with a principal without key, any fallback to a password must fail, not prompt.
    # The module only exposes the certificates carrying one tag (it reads it from the variable of the
    # GnuPG smartcard): the tag of the user, or the one of another user to present a foreign certificate.
    KRB5_CONFIG="${client_conf}" KRB5_TRACE=/dev/stderr KRB5CCNAME="FILE:/tmp/krb5cc-$2" CKMS_CONF="${WORK_DIR}/ckms-kerberos.toml" COSMIAN_PKCS11_GNUPG_KEY_TAG="${3:-$2}" \
      COSMIAN_PKCS11_LOGGING_LEVEL=warn \
      kinit -V -X "X509_user_identity=PKCS11:module_name=${PKCS11_LIB}" "$2@${realm}" </dev/null
    ;;
  klist)
    KRB5_CONFIG="${client_conf}" KRB5CCNAME="FILE:/tmp/krb5cc-$2" klist
    ;;
  kdclog)
    tail -n "${2:-20}" "${dir}/kdc.log"
    ;;
  *)
    echo "usage: $0 setup <principal>... | trust anchors|client-anchors <name> <cert.pem> | map <common-name> <principal> | start | kinit <principal> [kms-tag] | klist <principal> | kdclog [lines]" >&2
    exit 2
    ;;
esac
