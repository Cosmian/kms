#!/usr/bin/env bash
# Runs INSIDE the Linux container of test_strongswan.sh (issue #849); never run it on the host.
#
# Two strongSwan peers (left, right) in their own network namespaces, joined by a bridge in the
# container's root namespace; the root namespace also relays the namespaces' KMS traffic to the
# KMS that runs on the host:
#
#   left ns  10.99.0.2 --veth--+                      +--> socat 10.99.0.1:<port> --> host KMS
#   right ns 10.99.0.3 --veth--+-- br0 10.99.0.1 -----+
#
# Each peer is a `charon-systemd` whose `pkcs11` plugin loads libcosmian_pkcs11: the private key of
# the peer's certificate exists only in the KMS.
#
# Usage: strongswan_peers.sh setup | up | ping | list | down | pids
# Environment (set by test_strongswan.sh):
#   WORK_DIR        mounted work directory (pki/<peer>.crt, ckms-peers.toml)
#   PKCS11_LIB      libcosmian_pkcs11.so built for this container
#   KMS_RELAY       host:port of the KMS as seen from the container
#   KMS_PORT        port the namespaces use on 10.99.0.1
#   LEFT_KEY_ID, RIGHT_KEY_ID   KMS private key ids (PKCS#11 CKA_ID)
set -euo pipefail

BRIDGE_IP=10.99.0.1
declare -A PEER_IP=([left]=10.99.0.2 [right]=10.99.0.3)
declare -A PEER_KEY_ID=([left]="${LEFT_KEY_ID:-}" [right]="${RIGHT_KEY_ID:-}")
PEERS=(left right)
run_dir=/run/strongswan-test
peer_dir() { echo "${run_dir}/$1"; }

setup_network() {
  ip link add br0 type bridge
  ip addr add "${BRIDGE_IP}/24" dev br0
  ip link set br0 up
  local peer
  for peer in "${PEERS[@]}"; do
    ip netns add "${peer}"
    ip link add "v-${peer}" type veth peer name eth0 netns "${peer}"
    ip link set "v-${peer}" master br0 up
    ip -n "${peer}" addr add "${PEER_IP[${peer}]}/24" dev eth0
    ip -n "${peer}" link set eth0 up
    ip -n "${peer}" link set lo up
  done
  # The namespaces reach the KMS through the bridge address. socat forks per connection, which is
  # fine: it is not the process that loads libcosmian_pkcs11 (#1583).
  socat "TCP-LISTEN:${KMS_PORT},bind=${BRIDGE_IP},fork,reuseaddr" "TCP:${KMS_RELAY}" >"${run_dir}/socat.log" 2>&1 &
  echo $! >"${run_dir}/socat.pid"
}

# Hex of the key id: strongSwan's `handle` is the PKCS#11 CKA_ID in hex.
hex_id() { printf '%s' "$1" | od -An -tx1 | tr -d ' \n'; }

write_peer_config() { # <peer> <other>
  local peer="$1" other="$2" dir
  dir="$(peer_dir "${peer}")"
  mkdir -p "${dir}/swanctl/x509"
  cp "${WORK_DIR}/pki/${peer}.crt" "${WORK_DIR}/pki/${other}.crt" "${dir}/swanctl/x509/"
  cat >"${dir}/strongswan.conf" <<CONF
charon {
    load_modular = yes
    plugins {
        include /etc/strongswan.d/charon/*.conf
        vici { socket = unix://${dir}/charon.vici }
        pkcs11 {
            modules {
                cosmian {
                    path = ${PKCS11_LIB}
                    os_locking = yes
                }
            }
        }
    }
}
charon-systemd {
    journal { default = -1 }
    filelog { charon { path = ${dir}/charon.log  default = 1  ike = 2  cfg = 2  lib = 2  time_format = %H:%M:%S } }
}
CONF
  # Authentication is RSA PKCS#1 v1.5 only: the KMS PKCS#11 library does not advertise RSA-PSS (#1584).
  cat >"${dir}/swanctl/swanctl.conf" <<CONF
connections {
    ike {
        version = 2
        local_addrs = ${PEER_IP[${peer}]}
        remote_addrs = ${PEER_IP[${other}]}
        proposals = aes256-sha256-modp2048
        local {
            auth = pubkey
            certs = ${peer}.crt
            id = ${peer}.strongswan.test
        }
        remote {
            auth = pubkey
            certs = ${other}.crt
            id = ${other}.strongswan.test
        }
        children {
            net {
                local_ts = ${PEER_IP[${peer}]}/32
                remote_ts = ${PEER_IP[${other}]}/32
                esp_proposals = aes256gcm16-modp2048
            }
        }
    }
}
secrets {
    token_${peer} {
        handle = $(hex_id "${PEER_KEY_ID[${peer}]}")
        module = cosmian
    }
}
CONF
}

start_charon() { # <peer>
  local peer="$1" dir
  dir="$(peer_dir "${peer}")"
  # One process per peer: libcosmian_pkcs11 does not survive fork() (#1583), and charon-systemd
  # never forks.
  CKMS_CONF="${WORK_DIR}/ckms-peers.toml" COSMIAN_PKCS11_LOGGING_LEVEL=warn \
    STRONGSWAN_CONF="${dir}/strongswan.conf" \
    ip netns exec "${peer}" charon-systemd >"${dir}/charon.stdout" 2>&1 &
  echo $! >"${dir}/charon.pid"
  for _ in $(seq 1 30); do
    [ -S "${dir}/charon.vici" ] && return 0
    sleep 1
  done
  cat "${dir}/charon.stdout" "${dir}/charon.log" >&2 || true
  echo "ERROR: charon of ${peer} did not start" >&2
  return 1
}

swanctl_peer() { # <peer> <swanctl args...>
  local peer="$1" dir
  dir="$(peer_dir "$1")"
  shift
  SWANCTL_DIR="${dir}/swanctl" STRONGSWAN_CONF="${dir}/strongswan.conf" \
    swanctl "$@" --uri "unix://${dir}/charon.vici"
}

case "${1:-}" in
  setup)
    mkdir -p "${run_dir}"
    setup_network
    write_peer_config left right
    write_peer_config right left
    for peer in "${PEERS[@]}"; do
      start_charon "${peer}"
      swanctl_peer "${peer}" --load-all
    done
    ;;
  up) swanctl_peer left --initiate --child net --timeout 30 ;;
  ping) ip netns exec left ping -c 3 -W 2 "${PEER_IP[right]}" ;;
  list) swanctl_peer left --list-sas ;;
  down) swanctl_peer left --terminate --ike ike --timeout 10 ;;
  pids)
    for peer in "${PEERS[@]}"; do cat "$(peer_dir "${peer}")/charon.pid"; done
    ;;
  *)
    echo "usage: $0 setup|up|ping|list|down|pids" >&2
    exit 2
    ;;
esac
