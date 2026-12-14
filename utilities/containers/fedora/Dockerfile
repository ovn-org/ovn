FROM quay.io/fedora/fedora:44

ARG CONTAINERS_PATH

# Update distro, install packages and clean any possible leftovers
RUN dnf -y update \
    && \
    dnf -y install \
        autoconf \
        automake \
        checkpolicy \
        clang \
        curl \
        dhcp-client \
        dhcp-server \
        ethtool \
        gcc \
        gcc-c++ \
        git \
        glibc-langpack-en \
        groff \
        iproute \
        iproute-tc \
        iputils \
        jemalloc-devel \
        kernel-devel \
        kmod \
        libasan-static \
        libcap-ng-devel \
        libtool \
        libubsan-static \
        llvm-devel \
        net-tools \
        nfdump \
        nftables \
        ninja-build \
        nmap-ncat \
        numactl-devel \
        openssl \
        openssl-devel \
        procps-ng \
        python3-devel \
        python3-pip \
        rpmdevtools \
        rsync \
        selinux-policy-devel \
        tcpdump \
        unbound \
        unbound-devel \
        wget \
        which \
    && \
    # Conditionally install glibc-devel.i686 and libatomic.i686 on x86_64.
    dnf -y install --skip-unavailable \
      glibc-devel.i686 \
      libatomic.i686 \
    && \
    dnf clean all

WORKDIR /workspace

COPY $CONTAINERS_PATH/openbfdd.patch /tmp/openbfdd.patch

COPY $CONTAINERS_PATH/py-requirements.txt /tmp/py-requirements.txt

COPY $CONTAINERS_PATH/prepare.sh /tmp/prepare.sh

RUN /tmp/prepare.sh

CMD ["/usr/sbin/init"]
