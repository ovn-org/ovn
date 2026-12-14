FROM registry.hub.docker.com/library/ubuntu:26.04

ARG CONTAINERS_PATH

# Update distro, install packages and clean any possible leftovers
RUN apt update -y \
    && \
    apt upgrade -y \
    && \
    apt install -y \
        automake \
        bc \
        bsdextrautils \
        clang \
        curl \
        ethtool \
        gcc \
        git \
        gnu-coreutils \
        init \
        iproute2 \
        iputils-arping \
        iputils-ping \
        isc-dhcp-client \
        isc-dhcp-server \
        kmod \
        libelf-dev \
        libjemalloc2 \
        libjemalloc-dev \
        libnuma-dev \
        libpcap-dev \
        libssl-dev \
        libtool \
        libunbound-dev \
        libunwind-dev \
        llvm-dev \
        ncat \
        net-tools \
        nfdump \
        nftables \
        ninja-build \
        python3-dev \
        python3-pip \
        selinux-policy-dev \
        sudo \
        tcpdump \
        tzdata \
        wget \
    && \
    # Conditionally install gcc-multilib on amd64.
    apt satisfy -y 'gcc-multilib [amd64]' \
    && \
    apt autoremove \
    && \
    apt clean

# Replace tee with gnutee until uutils 0.13.0 lands in Ubuntu 26.04.
RUN update-alternatives --install /usr/local/bin/tee \
    tee "$(command -v gnutee)" 100

WORKDIR /workspace

COPY $CONTAINERS_PATH/openbfdd.patch /tmp/openbfdd.patch

COPY $CONTAINERS_PATH/py-requirements.txt /tmp/py-requirements.txt

COPY $CONTAINERS_PATH/prepare.sh /tmp/prepare.sh

# Ubuntu 24.04 marks the Python installation as externally managed, allow pip
# to install the packages despite that.
ENV PIP_BREAK_SYSTEM_PACKAGES 1

# The Python Babel fails to detect timezone when it is set to UTC only.
ENV TZ Etc/UTC

RUN /tmp/prepare.sh

CMD ["/sbin/init"]
