#!/bin/sh
# Test the public CLI; no router, provider or root privileges required.
set -eu
umask 077
cd "$(dirname "$0")"
bin=${ROUTER_BIN:-target/debug/router}
d=$(mktemp -d "${TMPDIR:?}/ax3ctl-init.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
url=https://example.invalid/sub
create() { printf '%s\n' "$1" | "$bin" init "$2" >"$d/out" 2>"$d/err"; }
create "$url" "$d/config.json"
test ! -s "$d/out" && test ! -s "$d/err" || exit 1
test "$(stat -c %a "$d/config.json")" = 600
cp "$d/config.json" "$d/original"
if create "$url" "$d/config.json"; then exit 1; fi
cmp "$d/config.json" "$d/original"
ln -s missing "$d/link"
if create "$url" "$d/link"; then exit 1; fi
test ! -e "$d/missing"
if create http://example.invalid/private "$d/bad"; then exit 1; fi
test ! -e "$d/bad"
test ! -s "$d/out"
grep -q 'HTTPS' "$d/err"
if grep -q 'example.invalid' "$d/err"; then exit 1; fi
if printf '%s\n%s\n' "$url" "$url" | "$bin" init "$d/bad" 2>/dev/null; then exit 1; fi
test ! -e "$d/bad"
"$bin" import "$d/config.json" "$d/copy"
if cmp -s "$d/config.json" "$d/copy"; then exit 1; fi
# A procd respawn must not install interception if the core disappeared.
printf '#!/bin/sh\ntouch /state/net-called\n' >"$d/net"
chmod +x "$d/net"
boot() {
    bwrap --unshare-all --dev /dev --proc /proc --ro-bind /usr/bin /bin \
        --ro-bind /usr/lib /usr/lib --symlink usr/lib /lib --symlink usr/lib /lib64 \
        --dir /var/lock --bind "$d" /state --ro-bind "$d/net" /usr/libexec/ax3ctl-net \
        --ro-bind "$bin" /router --ro-bind "$d/config.json" /etc/ax3ctl/config.json \
        "$@" /router run
}
boot --ro-bind /bin/true /usr/bin/sing-box
test -e "$d/net-called"
rm "$d/net-called"
if boot; then exit 1; fi
test ! -e "$d/net-called"
if [ -n "${SING_BOX:-}" ]; then
    bwrap --unshare-all --dev /dev --proc /proc --tmpfs /etc/ax3ctl \
        --ro-bind "$SING_BOX" /sing-box --ro-bind "$d/config.json" /profile.json \
        /sing-box check -D /etc/ax3ctl -c /profile.json
fi
echo 'PASS: standalone init, permissions, privacy, no clobber and fresh API secret'
