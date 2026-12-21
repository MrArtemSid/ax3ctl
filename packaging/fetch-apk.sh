#!/bin/sh
# Extract just OpenWrt's x86_64 host apk wrapper, binary and matching loader/libs.
set -eu
umask 077
: "${TMPDIR:?Set TMPDIR to a private scratch directory}"
[ "$(uname -sm)" = 'Linux x86_64' ] || exit 1
name=openwrt-imagebuilder-25.12.6-mediatek-filogic.Linux-x86_64
base=https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic
sha=8ce0da1e2fb3d0454ebeb1e3df5705f2145e09ffe6f00d5077c18369719daf83
work=$(mktemp -d "$TMPDIR/ax3ctl-host.XXXXXXXX")
archive=${IMAGEBUILDER:-$work/$name.tar.zst}
if [ -z "${IMAGEBUILDER:-}" ]; then
    curl -fsSL --proto '=https' --retry 2 -o "$archive" "$base/$name.tar.zst"
fi
printf '%s  %s\n' "$sha" "$archive" | sha256sum --check --status - || {
    echo 'OpenWrt ImageBuilder SHA-256 mismatch' >&2; exit 1
}
host=$name/staging_dir/host
tar --zstd -xf "$archive" -C "$work" "$host/bin/apk" "$host/bin/.apk.bin" "$host/lib"
[ -n "${IMAGEBUILDER:-}" ] || rm -f "$archive"
"$work/$host/bin/apk" --version >&2
printf '%s\n' "$work/$host/bin/apk"
