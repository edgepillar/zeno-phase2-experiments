#!/usr/bin/busybox sh
set -u
BB=/usr/bin/busybox
export PATH=/usr/bin:/bin:/sbin
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
$BB mkdir -p /dev /proc /sys /gnu
$BB mount -t devtmpfs devtmpfs /dev
$BB mount -t proc proc /proc
$BB mount -t sysfs sysfs /sys
printf 'ZENO_APT_INSTALL_BEGIN\n'
printf 'ZENO_KERNEL '
$BB uname -s -r -m

finish() {
    printf 'ZENO_APT_INSTALL_END %s\n' "$1"
    $BB sync
    $BB poweroff -f
}
stage() {
    label=$1
    shift
    "$@" >"/tmp/$label.stdout" 2>"/tmp/$label.stderr"
    code=$?
    printf 'ZENO_RESULT %s %s\n' "$label" "$code"
    printf 'ZENO_STDOUT %s ' "$label"
    $BB base64 -w 0 "/tmp/$label.stdout"
    printf '\nZENO_STDERR %s ' "$label"
    $BB base64 -w 0 "/tmp/$label.stderr"
    printf '\n'
    [ "$code" -eq 0 ] || finish "$code"
}
fingerprint() {
    value=$($BB sha256sum "$2")
    printf 'ZENO_INPUT %s %s\n' "$1" "${value%% *}"
}
$BB mkdir -p /tmp
stage bind_dev "$BB" mount --bind /dev /gnu/dev
stage mount_proc "$BB" mount -t proc proc /gnu/proc
stage snapshot_clock "$BB" date -u -s '2026-12-02 17:56:00'
fingerprint dpkg_status /gnu/var/lib/dpkg/status
fingerprint ubuntu_keyring /gnu/usr/share/keyrings/ubuntu-archive-keyring.gpg
for suite in noble noble-updates noble-security; do
    base="/gnu/opt/ubuntu-snapshot/dists/$suite"
    fingerprint "$suite/InRelease" "$base/InRelease"
    for component in main universe; do
        relative="$component/binary-arm64/Packages.xz"
        fingerprint "$suite/$relative" "$base/$relative"
    done
done
stage archive_sha256 "$BB" timeout 120 "$BB" chroot /gnu /bin/sh -c 'cd /opt/ubuntu-snapshot && /usr/bin/sha256sum -c /etc/zeno-apt-package-sha256'
stage apt_version "$BB" chroot /gnu /usr/bin/apt-get --version
stage apt_update "$BB" timeout 260 "$BB" chroot /gnu /usr/bin/apt-get -c /etc/zeno-apt.conf update
stage apt_install "$BB" timeout 620 "$BB" chroot /gnu /usr/bin/apt-get -c /etc/zeno-apt.conf --yes --no-install-recommends install build-essential gcc g++ clang libclang-dev pkg-config libssl-dev
stage installed_packages "$BB" chroot /gnu /usr/bin/dpkg-query -W '-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n'
fingerprint dpkg_status_after /gnu/var/lib/dpkg/status
stage gcc "$BB" chroot /gnu /usr/bin/gcc --version
stage gxx "$BB" chroot /gnu /usr/bin/g++ --version
stage clang "$BB" chroot /gnu /usr/bin/clang --version
stage openssl_pkg_config "$BB" chroot /gnu /usr/bin/pkg-config --modversion openssl
stage libclang_compile "$BB" timeout 90 "$BB" chroot /gnu /usr/bin/gcc -Wall -Wextra -Werror -I/usr/lib/llvm-18/include /opt/zeno-smoke/libclang.c -L/usr/lib/llvm-18/lib -lclang -o /tmp/zeno-libclang-smoke
stage libclang_execute "$BB" timeout 45 "$BB" chroot /gnu /tmp/zeno-libclang-smoke
stage cxx_compile "$BB" timeout 90 "$BB" chroot /gnu /usr/bin/g++ -std=c++17 -Wall -Wextra -Werror /opt/zeno-smoke/cxx.cc -o /tmp/zeno-cxx-smoke
stage cxx_execute "$BB" timeout 45 "$BB" chroot /gnu /tmp/zeno-cxx-smoke
fingerprint libclang_smoke_binary /gnu/tmp/zeno-libclang-smoke
fingerprint cxx_smoke_binary /gnu/tmp/zeno-cxx-smoke
finish 0
