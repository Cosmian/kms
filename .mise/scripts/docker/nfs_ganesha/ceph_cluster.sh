#!/usr/bin/env bash
# Bootstrap a single-node Ceph cluster (1 mon, 1 mgr, 1 memstore OSD, 1 MDS) holding a CephFS named
# "cephfs" with an empty directory /encrypted, the export root the kmip_fscrypt plugin turns into an
# fscrypt-encrypted tree. Test-only: no persistence, no redundancy.
set -euo pipefail

FSID=$(cat /proc/sys/kernel/random/uuid)
IP=$(hostname -i | awk '{print $1}')
mkdir -p /etc/ceph /var/lib/ceph/{mon/ceph-a,mgr/ceph-x,osd/ceph-0,mds/ceph-a} /var/run/ceph /var/log/ceph
chown -R ceph:ceph /var/lib/ceph /var/run/ceph /var/log/ceph
cat >/etc/ceph/ceph.conf <<CONF
[global]
fsid = ${FSID}
mon_host = ${IP}
osd_pool_default_size = 1
osd_pool_default_min_size = 1
mon_allow_pool_size_one = true
mon_warn_on_pool_no_redundancy = false
osd_objectstore = memstore
memstore_device_bytes = 1073741824
osd_crush_chooseleaf_type = 0
CONF

KR=/tmp/ceph.mon.keyring
ceph-authtool --create-keyring "$KR" --gen-key -n mon. --cap mon 'allow *'
ceph-authtool --create-keyring /etc/ceph/ceph.client.admin.keyring --gen-key -n client.admin \
  --cap mon 'allow *' --cap osd 'allow *' --cap mds 'allow *' --cap mgr 'allow *'
ceph-authtool "$KR" --import-keyring /etc/ceph/ceph.client.admin.keyring
monmaptool --create --add a "$IP" --fsid "$FSID" /tmp/monmap
chown ceph:ceph "$KR" /tmp/monmap
chmod 644 /etc/ceph/ceph.client.admin.keyring
ceph-mon --mkfs -i a --monmap /tmp/monmap --keyring "$KR" --setuser ceph --setgroup ceph
chown -R ceph:ceph /var/lib/ceph /var/run/ceph /var/log/ceph
ceph-mon -i a --setuser ceph --setgroup ceph
for _ in $(seq 60); do
  ceph -s >/dev/null 2>&1 && break
  sleep 1
done

ceph auth get-or-create mgr.x mon 'allow profile mgr' osd 'allow *' mds 'allow *' -o /var/lib/ceph/mgr/ceph-x/keyring
chown -R ceph:ceph /var/lib/ceph
ceph-mgr -i x --setuser ceph --setgroup ceph

OSD=$(ceph osd create)
ceph-osd -i "$OSD" --mkfs --mkkey --no-mon-config --setuser ceph --setgroup ceph
ceph auth add "osd.${OSD}" osd 'allow *' mon 'allow profile osd' mgr 'allow profile osd' \
  -i "/var/lib/ceph/osd/ceph-${OSD}/keyring"
ceph osd crush add "osd.${OSD}" 1.0 root=default host=localhost
ceph-osd -i "$OSD" --setuser ceph --setgroup ceph

ceph osd pool create cephfs_data 8
ceph osd pool create cephfs_metadata 8
ceph fs new cephfs cephfs_metadata cephfs_data
ceph auth get-or-create mds.a mon 'allow profile mds' osd 'allow rwx' mds 'allow *' -o /var/lib/ceph/mds/ceph-a/keyring
chown -R ceph:ceph /var/lib/ceph
ceph-mds -i a --setuser ceph --setgroup ceph

for _ in $(seq 120); do
  if ceph fs status cephfs 2>/dev/null | grep -q active && ceph osd stat | grep -q '1 up'; then
    python3 - <<'PY'
import cephfs
fs = cephfs.LibCephFS(conffile="/etc/ceph/ceph.conf")
fs.mount()
fs.mkdir("/encrypted", 0o755)
fs.unmount()
PY
    exit 0
  fi
  sleep 1
done
ceph -s >&2
exit 1
