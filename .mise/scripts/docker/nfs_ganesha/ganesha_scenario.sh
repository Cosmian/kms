#!/usr/bin/env bash
# Usage: ganesha_scenario.sh <kms-host> <kms-kmip-port> <kms-server-name> [kmip_key_id]
# (Re)start NFS-Ganesha exporting the CephFS directory /encrypted, fetching its fscrypt master key
# through the kmip_fscrypt plugin. Omit <kmip_key_id> to export without a key. Prints the plugin and
# export log lines (kmip, keyset, Root callbacks) once the server reports it is initialized.
set -euo pipefail
KMS_HOST=$1 KMS_PORT=$2 KMS_NAME=$3 KEY_ID=${4:-}
LOG=/var/log/ganesha.log

pkill ganesha.nfsd 2>/dev/null && sleep 2 || true
: >"$LOG"
cat >/etc/ganesha/ganesha.conf <<CONF
%plugin kmip_fscrypt
NFS_CORE_PARAM { Protocols = 4; Enable_NLM = false; Enable_RQUOTA = false; allow_set_io_flusher_fail = true; }
NFSV4 { Graceless = true; }
KMIP {
  cert = /kmip/client.crt;
  key = /kmip/client.key;
  ca = /kmip/ca.crt;
  protocol = 1.4;
  HOST { addr = ${KMS_HOST}; port = ${KMS_PORT}; servername = ${KMS_NAME}; verify_hostname = ${KMS_NAME}; }
}
EXPORT {
  Export_ID = 1;
  Path = /encrypted;
  Pseudo = /encrypted;
  Access_Type = RW;
  Squash = No_Root_Squash;
  ${KEY_ID:+kmip_key_id = ${KEY_ID};}
  FSAL { Name = CEPH; Filesystem = cephfs; }
}
CONF
(ganesha.nfsd -F -L "$LOG" -f /etc/ganesha/ganesha.conf -N NIV_EVENT >/var/log/ganesha.out 2>&1 &)
for _ in $(seq 60); do
  grep -q 'NFS SERVER INITIALIZED\|Server exiting' "$LOG" && break
  sleep 1
done
grep -E 'kmip|keyset|Root callbacks|Server exiting' "$LOG" | sed 's/^.*\] //'
