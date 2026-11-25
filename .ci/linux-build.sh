#!/bin/bash

set -o errexit

# Enable debug output for CI, optional for local
NO_DEBUG=${NO_DEBUG:-0}
if [ "$NO_DEBUG" = "0" ]; then
    set -x
fi

ARCH=${ARCH:-$(uname -m)}
USE_SPARSE=${USE_SPARSE:-"yes"}
COMMON_CFLAGS=""
OVN_CFLAGS="-DOVN_LFLOW_VALIDATE_TAGS"
OPTS="$OPTS --enable-Werror"
OVN_OPTS=""
JOBS=${JOBS:-"-j4"}
RECHECK=${RECHECK:-"no"}
TIMEOUT=${TIMEOUT:-"0"}

function install_dpdk()
{
    local DPDK_INSTALL_DIR="$(pwd)/dpdk-dir"
    local VERSION_FILE="${DPDK_INSTALL_DIR}/cached-version"
    local DPDK_PC=$(find $DPDK_INSTALL_DIR -type f -name libdpdk-libs.pc)

    # Export the following path for pkg-config to find the .pc file.
    export PKG_CONFIG_PATH="$(dirname $DPDK_PC):$PKG_CONFIG_PATH"

    if [ ! -f "${VERSION_FILE}" ]; then
        echo "Could not find DPDK in $DPDK_INSTALL_DIR"
        return 1
    fi

    # As we build inside a container we need to update the prefix.
    sed -i -E "s|^prefix=.*|prefix=${DPDK_INSTALL_DIR}|" $DPDK_PC

    # Update the library paths.
    sudo ldconfig
    echo "Found cached DPDK $(cat ${VERSION_FILE}) build in $DPDK_INSTALL_DIR"
}

function configure_ovs()
{
    if [ "$DPDK" ]; then
        # When DPDK is enabled, we need to build OVS twice. Once to have
        # ovs-vswitchd with DPDK. But OVN does not like the OVS libraries to
        # be compiled with DPDK enabled, hence we need a final clean build
        # with this disabled.
        install_dpdk

        pushd ovs
        ./boot.sh && ./configure CFLAGS="${COMMON_CFLAGS}" --with-dpdk=static \
            $* || { cat config.log; exit 1; }
        make $JOBS || { cat config.log; exit 1; }
        cp vswitchd/ovs-vswitchd vswitchd/ovs-vswitchd_with_dpdk
        popd
    fi

    pushd ovs
    ./boot.sh && ./configure CFLAGS="${COMMON_CFLAGS}" $* || \
        { cat config.log; exit 1; }
    make $JOBS || { cat config.log; exit 1; }
    popd

    if [ "$DPDK" ]; then
        cp ovs/vswitchd/ovs-vswitchd_with_dpdk ovs/vswitchd/ovs-vswitchd
    fi
}

function configure_ovn()
{
    configure_ovs $*
    ./boot.sh && ./configure CFLAGS="${COMMON_CFLAGS} ${OVN_CFLAGS}" \
        $OVN_OPTS $* || { cat config.log; exit 1; }
}

function configure_log_owner()
{
    local log_user="${LOG_OWNER%%:*}"
    local log_group="${LOG_OWNER#*:}"

    OVN_OPTS="$OVN_OPTS --enable-tmpfiles-log-ownership"
    OVN_OPTS="$OVN_OPTS --enable-sysusers-log-ownership"
    OVN_OPTS="$OVN_OPTS --with-log-user=${log_user}"
    OVN_OPTS="$OVN_OPTS --with-log-group=${log_group:-$log_user}"
}

function configure_sanitizers()
{
    # If AddressSanitizer and UndefinedBehaviorSanitizer are requested,
    # enable them, but only for OVN, not for OVS.  However, disable some
    # optimizations for OVS, to make sanitizer reports user friendly.
    COMMON_CFLAGS="${COMMON_CFLAGS} -O1 -fno-omit-frame-pointer -fno-common -g"
    OVN_CFLAGS="${OVN_CFLAGS} -fsanitize=address,undefined"
}

function configure_gcc()
{
    if [ "$ARCH" = "x86" ]; then
        # Adding m32 flag directly to CC to avoid any possible issues
        # with API/ABI difference on 'configure' and 'make' stages.
        export CC="$CC -m32"

        return
    fi

    if [ "$ARCH" = "x86_64" ] && [ "$USE_SPARSE" = "yes" ]; then
        # Enable sparse only for x86_64 architecture.
        OPTS="$OPTS --enable-sparse"
    fi

    if [ "$SANITIZERS" ]; then
        configure_sanitizers
        # Unlike for clang we also need to statically link the libraries.
        # https://gcc.gnu.org/bugzilla/show_bug.cgi?id=94328
        OVN_CFLAGS="${OVN_CFLAGS} -static-libasan -static-libubsan"
    fi
}

function configure_clang()
{
    if [ "$SANITIZERS" ]; then
        configure_sanitizers
    fi
    COMMON_CFLAGS="${COMMON_CFLAGS} -Wno-error=unused-command-line-argument"
}

function execute_dist_tests()
{
    # 'distcheck' will reconfigure with required options.
    # Now we only need to prepare the Makefile without sparse-wrapped CC.
    configure_ovn

    export DISTCHECK_CONFIGURE_FLAGS="$OPTS $OVN_OPTS"

    # Just list the tests during distcheck.
    if ! timeout -k 5m -v $TIMEOUT make distcheck \
        CFLAGS="${COMMON_CFLAGS} ${OVN_CFLAGS}" $JOBS \
        TESTSUITEFLAGS="-l"
    then
        # config.log is necessary for debugging.
        cat config.log
        exit 1
    fi
}

function run_tests()
{
    local errf="tests/testsuite.stderr"

    if ! timeout -k 5m -v $TIMEOUT make check \
        CFLAGS="${COMMON_CFLAGS} ${OVN_CFLAGS}" $JOBS \
        TESTSUITEFLAGS="$JOBS $TEST_RANGE" RECHECK=$RECHECK \
        SKIP_UNSTABLE=$SKIP_UNSTABLE 2> $errf
    then
        # The sdterr and testsuite.log is necessary for debugging.
        cat $errf tests/testsuite.log
        return 1
    fi

    if grep -q 'tests/testsuite.dir' $errf; then
        # Exit early in case testsuite compilation errors have been detected.
        # In order to make these errors as visible as possible, we don't
        # return and instead we exit directly.
        echo "Potential test compilation errors in stderr output"
        cat $errf
        exit 1
    fi
}

function execute_tests()
{
    configure_ovn $OPTS
    make $JOBS || { cat config.log; exit 1; }

    local stable_rc=0
    local unstable_rc=0

    if ! SKIP_UNSTABLE=yes run_tests; then
        stable_rc=1
    fi

    if [ "$UNSTABLE" ]; then
        if ! SKIP_UNSTABLE=no TEST_RANGE="-k unstable" RECHECK=yes \
                run_tests; then
            unstable_rc=1
        fi
    fi

    if [[ $stable_rc -ne 0 ]] || [[ $unstable_rc -ne 0 ]]; then
        exit 1
    fi
}

function run_system_tests()
{
    local type=$1
    local log_file=$2

    if ! sudo timeout -k 5m -v $TIMEOUT make $type \
        TESTSUITEFLAGS="$TEST_RANGE" RECHECK=$RECHECK \
        SKIP_UNSTABLE=$SKIP_UNSTABLE UPGRADE_TEST=$UPGRADE_TEST \
        BASE_VERSION=$BASE_VERSION; then
        # Suppress output locally when NO_DEBUG not 0.
        if [ "$NO_DEBUG" = "0" ]; then
            cat tests/$log_file
        fi
        return 1
    fi
}

function execute_system_tests()
{
    # Upgrade tests build separately
    if [ "$UPGRADE_TEST" != "yes" ]; then
        configure_ovn $OPTS
        make $JOBS || { cat config.log; exit 1; }
    fi

    local stable_rc=0
    local unstable_rc=0

    if ! SKIP_UNSTABLE=yes run_system_tests $@; then
        stable_rc=1
    fi

    if [ "$UNSTABLE" ]; then
        if [[ "$TEST_RANGE" == *"-d"* ]]; then
            TEST_RANGE="-k unstable -d"
        else
            TEST_RANGE="-k unstable"
        fi
        if ! SKIP_UNSTABLE=no RECHECK=yes run_system_tests $@; then
            unstable_rc=1
        fi
    fi

    if [[ $stable_rc -ne 0 ]] || [[ $unstable_rc -ne 0 ]]; then
        exit 1
    fi
}

configure_$CC

if [ "$LOG_OWNER" ]; then
    configure_log_owner
fi

if [ "$TESTSUITE" ]; then
    case "$TESTSUITE" in
        "test")
        execute_tests
        ;;

        "dist-test")
        execute_dist_tests
        ;;

        "system-test")
        execute_system_tests "check-kernel" "system-kmod-testsuite.log"
        ;;

        "system-test-userspace")
        execute_system_tests "check-system-userspace" \
            "system-userspace-testsuite.log"
        ;;

        "system-test-dpdk")
        # The dpdk tests need huge page memory, so reserve some 2M pages.
        sudo bash -c "echo 2048 > /sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"
        execute_system_tests "check-system-dpdk" "system-dpdk-testsuite.log"
        ;;

        "upgrade-test")
        execute_system_tests "check-upgrade" "system-kmod-testsuite.log"
        ;;
    esac
else
    configure_ovn $OPTS
    make $JOBS || { cat config.log; exit 1; }
fi

exit 0
