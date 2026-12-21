#!/bin/sh
# Build from explicit inputs only. No package manager, Git or network writes.
set -eu
export LC_ALL=C SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1792273538}
: "${TMPDIR:?Set TMPDIR to a private scratch directory}"
: "${APK:=apk}"
arch=${AX3CTL_ARCH:-aarch64_cortex-a53}
version=${AX3CTL_VERSION:-0.2.0-r1}
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
pack=$repo/packaging
case "$arch" in
    aarch64_cortex-a53) cpu=aarch64; machine=AArch64 ;;
    x86_64) cpu=x86_64; machine='Advanced Micro Devices X86-64' ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
bin=${ROUTER_BIN:-$repo/target/$cpu-unknown-linux-musl/release/router}
case "$version" in ''|*[!0-9.r-]*) echo 'Invalid version' >&2; exit 1 ;; esac
umask 022
work=$(mktemp -d "$TMPDIR/ax3ctl-pkg.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
stage=$work/root
meta=$stage/lib/apk/packages
mkdir -p "$meta"
# Reject unexpected entries (including dotfiles and links) without opening them.
cut -d' ' -f2 "$pack/payload" | sort > "$work/expected"
(cd "$repo/root" && find . ! -type d -printf '%P\n') > "$work/actual"
sort -o "$work/actual" "$work/actual"
cmp -s "$work/expected" "$work/actual" || {
    echo 'Unexpected/missing root payload. Review packaging/payload.' >&2; exit 1
}
while read -r mode path; do
    src=$repo/root/$path
    [ -f "$src" ] && [ ! -L "$src" ] || exit 1
    install -Dm "$mode" "$src" "$stage/$path"
done < "$pack/payload"
chmod 0700 "$stage/etc/ax3ctl"
# A local UCI export (even one with a second enabled option) is not a default.
printf "config ax3ctl 'main'\n\toption enabled '0'\n" | cmp -s - "$stage/etc/config/ax3ctl" || {
    echo 'Expected pristine disabled UCI default' >&2; exit 1
}
install -Dm755 "$bin" "$stage/usr/bin/ax3ctl"
readelf -hlWd "$stage/usr/bin/ax3ctl" > "$work/elf"
if ! grep -Eq "Machine: +$machine$" "$work/elf" || ! grep -Eq 'Type: +(EXEC|DYN)' "$work/elf" ||
    grep -Eq 'INTERP|NEEDED' "$work/elf"; then
    echo "Expected a static $cpu router ELF" >&2; exit 1
fi
# Same control files as OpenWrt include/package-pack.mk. Site data is not owned.
(cd "$stage" && find . -type f -printf '/%P\n') | sort > "$work/ax3ctl.list"
mv "$work/ax3ctl.list" "$meta/ax3ctl.list"
printf '%s\n' /etc/config/ax3ctl /etc/ax3ctl/lan.nft > "$meta/ax3ctl.conffiles"
while read -r path; do
    hash=$(sha256sum "$stage$path")
    printf '%s %s\n' "$path" "${hash%% *}"
done < "$meta/ax3ctl.conffiles" > "$meta/ax3ctl.conffiles_static"
# Normalize even old input timestamps and omit host-specific extended attributes.
find "$stage" -exec touch -d "@$SOURCE_DATE_EPOCH" {} +
deps='busybox ca-bundle curl firewall4 ip-full jsonfilter kmod-nft-tproxy luci-base nftables-json procd rpcd sing-box-extended ubus uci'
set -- "$APK" mkpkg --no-xattrs --files "$stage" --output "$work/ax3ctl.apk" \
    --info name:ax3ctl --info "version:$version" --info "arch:$arch" \
    --info 'description:AX3CTL controller, procd service and LuCI interface' \
    --info "build-time:$SOURCE_DATE_EPOCH" --info "depends:$deps" \
    --script "post-install:$pack/post-change" --script "post-upgrade:$pack/post-change" \
    --script "pre-deinstall:$pack/pre-deinstall" --script "post-deinstall:$pack/post-change"
if [ -n "${APK_SIGN_KEY:-}" ]; then set -- "$@" --sign-key "$APK_SIGN_KEY"; fi
# apk records the owner's NAME. Never leak the build account into the package.
if [ "$(id -u)" = 0 ]; then "$@"; else unshare -Ur "$@"; fi
out=${OUT_DIR:-$pack/out}/$arch
mkdir -p "$out"
file=$out/ax3ctl-$version.apk
mv -f "$work/ax3ctl.apk" "$file"
sha256sum "$file"
