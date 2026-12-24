#!/usr/bin/env bash
# Runs INSIDE the Linux container of test_release_signing.sh (issue #1386); never run it on the host.
#
# Signs git commits and tags, an apt repository and an RPM package with keys that stay in the KMS,
# and verifies each artifact with public material only:
#   - OpenPGP (git, apt, rpm): gpg-agent --> gnupg-pkcs11-scd --> libcosmian_pkcs11 --KMIP--> KMS.
#   - SSH (git `gpg.format=ssh`): ssh-keygen -Y sign --> ssh-agent --> ssh-pkcs11-helper --> libcosmian_pkcs11.
# gpg-agent and ssh-agent start the PKCS#11 stack in a process of their own (exec, never fork() of a
# process that loaded the module: libcosmian_pkcs11 does not survive it, #1583).
#
# Usage: release_signing_run.sh setup-gpg <name> <kms-tag> | setup-ssh
#        | git-sign gpg|ssh <signer> | git-verify gpg|ssh <signer> <trusted> [tampered]
#        | apt-sign <signer> | apt-verify <signer> <trusted> [tampered]
#        | rpm-sign <signer> | rpm-verify <signer> <trusted> [tampered]
# <signer> is a GnuPG identity name (setup-gpg) or, for `git-*  ssh`, the 1-based index of a key listed by setup-ssh.
# Environment (set by test_release_signing.sh):
#   WORK_DIR      mounted work directory (ckms-release.toml, exported public keys)
#   PKCS11_LIB    libcosmian_pkcs11.so built for this container
set -euo pipefail

export CKMS_CONF="${WORK_DIR}/ckms-release.toml"
ssh_sock=/tmp/ssh-agent.sock
email() { echo "$1@release.test"; }
gnupg_home() { echo "/tmp/gnupg-$1"; }
# A public-key-only GnuPG home: verification never involves the KMS.
verify_home() {
  local home="/tmp/verify-$1"
  if [ ! -d "${home}" ]; then
    mkdir -m 700 "${home}"
    GNUPGHOME="${home}" gpg --batch --quiet --import "${WORK_DIR}/$1.asc"
  fi
  echo "${home}"
}
ssh_key() { sed -n "${1}p" /tmp/ssh-keys.pub; }

case "${1:-}" in
  setup-gpg)
    name="$2" tag="$3"
    home="$(gnupg_home "${name}")"
    rm -rf "${home}"
    mkdir -m 700 "${home}"
    # gnupg-pkcs11-scd replaces scdaemon: the certificate tagged <tag> in the KMS is the "card".
    cat >"${home}/gnupg-pkcs11-scd.conf" <<CONF
providers cosmian
provider-cosmian-library ${PKCS11_LIB}
provider-cosmian-allow-protected-auth
CONF
    echo "scdaemon-program /usr/bin/gnupg-pkcs11-scd" >"${home}/gpg-agent.conf"
    export GNUPGHOME="${home}" COSMIAN_PKCS11_GNUPG_KEY_TAG="${tag}"
    # --card-status makes the agent learn the card: it writes the stub of the KMS key.
    timeout 120 gpg --batch --card-status
    grip="$(timeout 120 gpg-connect-agent "SCD LEARN --force" /bye | awk '/^S KEYPAIRINFO/ { print $3; exit }')"
    [ -n "${grip}" ] || {
      echo "ERROR: gnupg-pkcs11-scd found no key tagged ${tag} in the KMS" >&2
      exit 1
    }
    # An OpenPGP key over the KMS key: gpg asks the agent (so the KMS) for the self-signature.
    cat >"${home}/key.params" <<PARAMS
%no-protection
Key-Type: RSA
Key-Grip: ${grip}
Key-Usage: sign
Name-Real: ${name}
Name-Email: $(email "${name}")
Expire-Date: 0
%commit
PARAMS
    timeout 120 gpg --batch --generate-key "${home}/key.params"
    gpg --batch --list-secret-keys --with-keygrip "$(email "${name}")"
    # The agent keeps a stub that points at the token, never the key.
    for stub in "${home}"/private-keys-v1.d/*.key; do
      grep -q "shadowed-private-key" "${stub}" || {
        echo "ERROR: ${stub} is not a smartcard stub" >&2
        exit 1
      }
    done
    gpg --batch --export "$(email "${name}")" >"${WORK_DIR}/${name}.gpg"
    gpg --batch --armor --export "$(email "${name}")" >"${WORK_DIR}/${name}.asc"
    ;;

  setup-ssh)
    rm -f "${ssh_sock}"
    # Debian's ssh-agent only loads providers from /usr/lib and /usr/local/lib unless told otherwise.
    ssh-agent -a "${ssh_sock}" -P "$(dirname "${PKCS11_LIB}")/*" >/dev/null
    # ssh-add insists on a PIN: the module has a protected authentication path and ignores it.
    printf '#!/bin/sh\necho 0000\n' >/tmp/pin.sh
    chmod +x /tmp/pin.sh
    SSH_AUTH_SOCK="${ssh_sock}" SSH_ASKPASS=/tmp/pin.sh SSH_ASKPASS_REQUIRE=force \
      timeout 120 ssh-add -s "${PKCS11_LIB}" </dev/null
    SSH_AUTH_SOCK="${ssh_sock}" ssh-add -L | awk '/^ecdsa-sha2-nistp256 / { print $1, $2 }' >/tmp/ssh-keys.pub
    [ "$(wc -l </tmp/ssh-keys.pub)" -ge 2 ] || {
      echo "ERROR: ssh-agent loaded fewer than two ECDSA keys from the KMS" >&2
      exit 1
    }
    cp /tmp/ssh-keys.pub "${WORK_DIR}/ssh-keys.pub"
    ;;

  git-sign)
    kind="$2" signer="$3"
    repo="/tmp/git-${kind}-${signer}"
    rm -rf "${repo}"
    git init -q "${repo}"
    cd "${repo}"
    git config user.name "Release Signer"
    git config user.email "$(email release)"
    case "${kind}" in
      gpg)
        GNUPGHOME="$(gnupg_home "${signer}")"
        export GNUPGHOME
        git config user.signingkey "$(email "${signer}")"
        ;;
      ssh)
        export SSH_AUTH_SOCK="${ssh_sock}"
        git config gpg.format ssh
        # A literal key: ssh-keygen asks the agent, whose key lives in the KMS.
        git config user.signingkey "key::$(ssh_key "${signer}")"
        ;;
    esac
    echo "release 1.0" >VERSION
    git add VERSION
    timeout 120 git commit -S -q -m "release 1.0"
    timeout 120 git tag -s -m "release 1.0" v1.0
    ;;

  git-verify)
    kind="$2" signer="$3" trusted="$4" mode="${5:-}"
    cd "/tmp/git-${kind}-${signer}"
    commit=HEAD tag=v1.0
    if [ "${mode}" = tampered ]; then
      # Same signature header, altered message: the signed text no longer matches.
      commit="$(git cat-file commit HEAD | sed 's/^release 1.0$/release 1.0 (tampered)/' | git hash-object -t commit -w --stdin)"
      tag="$(git cat-file tag v1.0 | sed 's/^release 1.0$/release 1.0 (tampered)/' | git hash-object -t tag -w --stdin)"
    fi
    case "${kind}" in
      gpg)
        GNUPGHOME="$(verify_home "${trusted}")"
        export GNUPGHOME
        ;;
      ssh)
        echo "release@release.test $(ssh_key "${trusted}")" >/tmp/allowed_signers
        git config gpg.ssh.allowedSignersFile /tmp/allowed_signers
        ;;
    esac
    git verify-commit "${commit}"
    git verify-tag "${tag}"
    ;;

  apt-sign)
    signer="$2"
    GNUPGHOME="$(gnupg_home "${signer}")"
    export GNUPGHOME
    repo="/tmp/apt-${signer}"
    rm -rf "${repo}"
    mkdir "${repo}"
    cd "${repo}"
    printf 'Package: hello\nVersion: 1\nArchitecture: all\nMaintainer: Release <release@release.test>\nFilename: ./hello_1_all.deb\nSize: 1\nDescription: test\n' >Packages
    apt-ftparchive release . >Release
    timeout 120 gpg --batch --yes -u "$(email "${signer}")" --clearsign -o InRelease Release
    timeout 120 gpg --batch --yes -u "$(email "${signer}")" --armor --detach-sign -o Release.gpg Release
    ;;

  apt-verify)
    signer="$2" trusted="$3" mode="${4:-}"
    check=/tmp/apt-check
    rm -rf "${check}"
    cp -r "/tmp/apt-${signer}" "${check}"
    if [ "${mode}" = tampered ]; then
      sed -i 's/^Date: .*/Date: Mon, 01 Jan 2001 00:00:00 UTC/' "${check}/InRelease" "${check}/Release"
    fi
    # apt checks InRelease the way a client would, gpgv the detached signature.
    echo "deb [signed-by=${WORK_DIR}/${trusted}.gpg] file:${check} ./" >"${check}.list"
    rm -rf /tmp/apt-lists
    mkdir /tmp/apt-lists
    apt-get update -o Dir::Etc::sourcelist="${check}.list" -o Dir::Etc::sourceparts=/dev/null \
      -o Dir::State::lists=/tmp/apt-lists -o APT::Sandbox::User=root
    gpgv --keyring "${WORK_DIR}/${trusted}.gpg" "${check}/Release.gpg" "${check}/Release"
    ;;

  rpm-sign)
    signer="$2"
    GNUPGHOME="$(gnupg_home "${signer}")"
    export GNUPGHOME
    if [ ! -f /tmp/rpm/hello.rpm ]; then
      mkdir -p /tmp/rpm/SPECS
      cat >/tmp/rpm/SPECS/hello.spec <<'SPEC'
Name: hello
Version: 1
Release: 1
Summary: Signing test package
License: MIT
BuildArch: noarch
%description
Signing test package.
%install
mkdir -p %{buildroot}/usr/share/hello
head -c 20000 /dev/urandom | od -An -tx1 >%{buildroot}/usr/share/hello/data
%files
/usr/share/hello/data
SPEC
      rpmbuild -bb --define "_topdir /tmp/rpm" /tmp/rpm/SPECS/hello.spec
      cp /tmp/rpm/RPMS/noarch/hello-1-1.noarch.rpm /tmp/rpm/hello.rpm
    fi
    cp /tmp/rpm/hello.rpm "/tmp/rpm/signed-${signer}.rpm"
    # Debian's rpm defaults to gpg2; the stack here provides gpg.
    timeout 120 rpmsign --define "__gpg /usr/bin/gpg" --define "_gpg_name $(email "${signer}")" --addsign "/tmp/rpm/signed-${signer}.rpm"
    ;;

  rpm-verify)
    signer="$2" trusted="$3" mode="${4:-}"
    pkg="/tmp/rpm/check.rpm"
    cp "/tmp/rpm/signed-${signer}.rpm" "${pkg}"
    if [ "${mode}" = tampered ]; then
      # One inverted byte in the compressed payload, far from the signed header.
      # Inverting (not overwriting) guarantees a change whatever the random payload byte is.
      off=$(($(stat -c %s "${pkg}") - 200))
      byte=$(od -An -tu1 -j "${off}" -N1 "${pkg}")
      printf '%b' "\\0$(printf '%03o' $((byte ^ 255)))" | dd of="${pkg}" bs=1 seek="${off}" conv=notrunc 2>/dev/null
    fi
    rm -rf /tmp/rpmdb
    mkdir /tmp/rpmdb
    rpmkeys --dbpath /tmp/rpmdb --import "${WORK_DIR}/${trusted}.asc"
    out="$(rpmkeys --dbpath /tmp/rpmdb -Kv "${pkg}" 2>&1)" || {
      echo "${out}"
      exit 1
    }
    echo "${out}"
    grep -q "Signature, key ID" <<<"${out}" && grep -q ": OK" <<<"${out}" && ! grep -qE "BAD|NOKEY" <<<"${out}"
    ;;

  *)
    echo "usage: $0 setup-gpg|setup-ssh|git-sign|git-verify|apt-sign|apt-verify|rpm-sign|rpm-verify ..." >&2
    exit 2
    ;;
esac
