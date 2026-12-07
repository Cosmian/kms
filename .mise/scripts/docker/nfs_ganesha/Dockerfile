# NFS-Ganesha (kmip_fscrypt plugin) + a single-node Ceph cluster, used by
# .mise/scripts/test/interop/test_nfs_ganesha.sh.
#
# Why built from source: the kmip_fscrypt plugin is not shipped by any distribution package
# (Ubuntu 24.04 packages Ganesha 4.3, which predates it) and it needs a libcephfs that exports the
# userspace fscrypt API (ceph_add_fscrypt_key, ...), which only Ceph "umbrella" (21.x) provides.
#
# Supply chain (dependencies.instructions.md): the base image is pinned by digest; the Ceph apt key by
# SHA-256; the Ceph packages by exact version from the immutable per-release repository
# (debian-<CEPH_VERSION>, not the moving debian-umbrella channel); NFS-Ganesha by tag AND commit SHA
# (its submodules are pinned by the gitlinks of that commit). Only the Ubuntu 24.04 build dependencies
# come unpinned from the signed Ubuntu archive; they are build-time and not part of the tested product.
# Bump: new tag, then `git ls-remote https://github.com/nfs-ganesha/nfs-ganesha.git 'refs/tags/<tag>^{}'`.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG DEBIAN_FRONTEND=noninteractive
ARG CEPH_VERSION=21.2.0
ARG GANESHA_VERSION=V15.13
ARG GANESHA_COMMIT=caaa4ec7c350f2a0491651ac30411bcdefaaa885

RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ca-certificates curl gnupg git build-essential cmake bison flex pkg-config python3 \
      libnfsidmap-dev libkrb5-dev libcap-dev libacl1-dev libjemalloc-dev libblkid-dev libssl-dev \
      uuid-dev liburcu-dev libnsl-dev libattr1-dev libcurl4-openssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Ceph apt key: pinned by hash (recompute: curl -fsSL https://download.ceph.com/keys/release.asc | sha256sum).
RUN curl -fsSL -o /tmp/ceph-release.asc https://download.ceph.com/keys/release.asc \
    && echo "46207b03a3645e7d6f83790dc6c0fddb6bd08fd5a21843845cb1f294d96d8c3e  /tmp/ceph-release.asc" | sha256sum -c - \
    && gpg --dearmor -o /usr/share/keyrings/ceph.gpg /tmp/ceph-release.asc \
    && echo "deb [signed-by=/usr/share/keyrings/ceph.gpg] https://download.ceph.com/debian-${CEPH_VERSION}/ noble main" \
       > /etc/apt/sources.list.d/ceph.list \
    && apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      ceph-mon="${CEPH_VERSION}-1noble" ceph-mgr="${CEPH_VERSION}-1noble" ceph-osd="${CEPH_VERSION}-1noble" \
      ceph-mds="${CEPH_VERSION}-1noble" ceph-common="${CEPH_VERSION}-1noble" \
      python3-cephfs="${CEPH_VERSION}-1noble" libcephfs-dev="${CEPH_VERSION}-1noble" \
      librados-dev="${CEPH_VERSION}-1noble" \
    && rm -rf /var/lib/apt/lists/*

# CMake enables USE_FSAL_CEPH_FSCRYPT (and so builds libkmip_fscrypt.so) only when libcephfs exports the fscrypt API.
RUN git clone --depth 1 --branch "${GANESHA_VERSION}" --recurse-submodules --shallow-submodules \
      https://github.com/nfs-ganesha/nfs-ganesha.git /src \
    && test "$(git -C /src rev-parse HEAD)" = "${GANESHA_COMMIT}" \
    && cmake -S /src/src -B /src/build -DCMAKE_BUILD_TYPE=Release \
      -DUSE_FSAL_CEPH=ON -DUSE_FSAL_VFS=OFF -DUSE_FSAL_XFS=OFF -DUSE_FSAL_GLUSTER=OFF -DUSE_FSAL_RGW=OFF \
      -DUSE_FSAL_GPFS=OFF -DUSE_FSAL_PROXY_V3=OFF -DUSE_FSAL_PROXY_V4=OFF -DUSE_NFS_RDMA=OFF \
      -DUSE_ADMIN_TOOLS=OFF -DUSE_GUI_ADMIN_TOOLS=OFF -DUSE_DBUS=OFF -DUSE_MAN_PAGE=OFF \
      -DUSE_RADOS_RECOV=OFF -DRADOS_URLS=OFF -DUSE_LTTNG=OFF | tee /tmp/cmake.log \
    && grep -q 'USE_FSAL_CEPH_FSCRYPT = ON' /tmp/cmake.log \
    && cmake --build /src/build -j"$(nproc)" && cmake --install /src/build \
    && test -f /usr/lib/ganesha/libkmip_fscrypt.so \
    && rm -rf /src /tmp/cmake.log

# gperftools' tcmalloc (linked into the Ceph daemons) crashes on 16 KiB-page hosts such as Apple-silicon
# Docker VMs ("Illegal instruction"); jemalloc is a drop-in replacement and harmless elsewhere.
RUN ln -s "$(ldconfig -p | awk '/libjemalloc.so.2/ {print $NF; exit}')" /usr/local/lib/libjemalloc.so.2
ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2

COPY ceph_cluster.sh ganesha_scenario.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/ceph_cluster.sh /usr/local/bin/ganesha_scenario.sh \
    && mkdir -p /etc/ganesha /var/lib/nfs/ganesha /var/run/ganesha
CMD ["sleep", "infinity"]
