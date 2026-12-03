#!/usr/bin/busybox sh
set -u
BB=/usr/bin/busybox
export PATH=/usr/bin:/bin:/sbin
export LC_ALL=C

$BB mkdir -p /dev /proc /sys /tmp /gnu
$BB mount -t devtmpfs devtmpfs /dev
$BB mount -t proc proc /proc
$BB mount -t sysfs sysfs /sys
printf 'ZENO_GNU_BEGIN\n'
printf 'ZENO_KERNEL '
$BB uname -s -r -m

finish() {
    printf 'ZENO_GNU_END %s\n' "$1"
    $BB sync
    $BB poweroff -f
}
bootstrap() {
    "$@" > /tmp/gnu-stage.stdout 2> /tmp/gnu-stage.stderr
    code=$?
    if [ "$code" -ne 0 ]; then
        printf 'ZENO_BOOTSTRAP_FAILURE %s ' "$code"
        $BB base64 -w 0 /tmp/gnu-stage.stderr
        printf '\n'
        finish "$code"
    fi
}
fingerprint() {
    value=$($BB sha256sum "$2")
    printf 'ZENO_PAYLOAD %s %s\n' "$1" "${value%% *}"
}
bootstrap "$BB" mount --bind /dev /gnu/dev
bootstrap "$BB" mount -t proc proc /gnu/proc
fingerprint installed_rustc /gnu/opt/zeno-rust/bin/rustc
fingerprint installed_cargo /gnu/opt/zeno-rust/bin/cargo
fingerprint installed_loader /gnu/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1
fingerprint installed_libc /gnu/usr/lib/aarch64-linux-gnu/libc.so.6

export CARGO_HOME=/tmp/host-cargo
export CARGO_TARGET_DIR=/tmp/host-rust-result
export CARGO_NET_OFFLINE=true
export CARGO_INCREMENTAL=0
export RUSTC=/opt/zeno-rust/bin/rustc
export RUST_BACKTRACE=0
ulimit -f 16384
run_check() {
    name=$1
    shift
    "$BB" timeout 180 "$BB" chroot /gnu "$@" >"/tmp/$name.stdout" 2>"/tmp/$name.stderr"
    rc=$?
    printf 'ZENO_RESULT %s %s\n' "$name" "$rc"
    printf 'ZENO_STDOUT %s ' "$name"
    $BB base64 -w 0 "/tmp/$name.stdout"
    printf '\nZENO_STDERR %s ' "$name"
    $BB base64 -w 0 "/tmp/$name.stderr"
    printf '\n'
}
run_check glibc /usr/bin/getconf GNU_LIBC_VERSION
run_check rustc /opt/zeno-rust/bin/rustc -vV
run_check cargo /opt/zeno-rust/bin/cargo -V
run_check cargo_check /opt/zeno-rust/bin/cargo check --manifest-path /opt/smoke/Cargo.toml --offline --locked --lib --message-format=json
set -- /gnu/tmp/host-rust-result/debug/deps/libzeno_host_smoke-*.rmeta
if [ "$#" -eq 1 ] && [ -f "$1" ]; then
    digest=$($BB sha256sum "$1")
    size=$($BB stat -c %s "$1")
    printf 'ZENO_RMETA %s %s\n' "$size" "${digest%% *}"
fi
finish 0
