#!/bin/sh
# Test actual apk transactions in a network-isolated, throwaway root.
set -eu
cd "$(dirname "$0")"
: "${TMPDIR:?Set TMPDIR to a private scratch directory}"
: "${APK:=apk}"
export APK LC_ALL=C
umask 077
t=$(mktemp -d "$TMPDIR/ax3ctl-test.XXXXXXXX")
trap 'rm -rf "$t"' EXIT
root=$t/root
arch=${AX3CTL_ARCH:-aarch64_cortex-a53}
version=0.2.0-r1
unset APK_SIGN_KEY
export AX3CTL_VERSION=$version
case "$arch" in
    aarch64_cortex-a53) cpu=aarch64; other=x86_64 ;;
    x86_64) cpu=x86_64; other=aarch64_cortex-a53 ;;
    *) exit 1 ;;
esac
export ROUTER_BIN=${ROUTER_BIN:-$PWD/target/$cpu-unknown-linux-musl/release/router}
file=$arch/ax3ctl-$version.apk
OUT_DIR=$t/first ./packaging/build.sh
OUT_DIR=$t/second ./packaging/build.sh
cmp "$t/first/$file" "$t/second/$file"
if AX3CTL_ARCH=$other OUT_DIR=$t/wrong ./packaging/build.sh 2>"$t/error"; then exit 1; fi
grep -q 'Expected a static' "$t/error"
"$APK" adbdump --format json "$t/first/$file" > "$t/pkg.json"
deps='busybox ca-bundle curl firewall4 ip-full jsonfilter kmod-nft-tproxy luci-base nftables-json procd rpcd ubus uci'
python3 - "$t/pkg.json" "$arch" "$version" "$deps" <<'PY'
import hashlib, json, os, sys
from pathlib import Path
metadata, arch, version, deps = sys.argv[1:]
pkg = json.loads(Path(metadata).read_text())
info = pkg['info']
assert (info['name'], info['version'], info['arch']) == ('ax3ctl', version, arch)
assert set(info['depends']) == set(deps.split()) | {'sing-box-extended'}
assert set(pkg['scripts']) == {'post-install','post-upgrade','pre-deinstall','post-deinstall'}
expected = {str(f.relative_to('root')):f for f in Path('root').rglob('*') if f.is_file()}
expected['usr/bin/ax3ctl'] = Path(os.environ['ROUTER_BIN'])
config = {'etc/config/ax3ctl', 'etc/ax3ctl/lan.nft'}
assert {p for p in expected if p.startswith('etc/')} == config | {'etc/init.d/ax3ctl'}
assert all(not f.is_symlink() for f in expected.values())
sha = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
hashes = {name:sha(path) for name, path in expected.items()}
control = {'list': ''.join('/'+p+'\n' for p in sorted(expected)),
           'conffiles': ''.join('/'+p+'\n' for p in sorted(config,reverse=True)),
           'conffiles_static': ''.join('/'+p+' '+hashes[p]+'\n' for p in sorted(config,reverse=True))}
for suffix, text in control.items():
    hashes['lib/apk/packages/ax3ctl.'+suffix] = hashlib.sha256(text.encode()).hexdigest()
for folder in pkg['paths']:
    directory = folder.get('name','')
    mode = 0o700 if directory == 'etc/ax3ctl' else 0o755
    assert folder['acl'] == dict(user='root',group='root',mode=mode), directory
    for f in folder.get('files',[]):
        path = directory+'/'+f['name']
        assert f['hash'] == hashes.pop(path), path
        mode = 0o600 if path in config else 0o755 if path.startswith(('usr/bin/', 'usr/libexec/', 'etc/init.d/')) else 0o644
        assert f['acl'] == dict(user='root',group='root',mode=mode), path
        assert f['mtime'] == info['build-time']
assert not hashes, hashes
print('OK: reproducible APK, target, dependencies, hooks, file hashes, owners and modes')
PY
# Use OpenWrt BusyBox and UCI, never a live OpenWrt installation.
fs=${OPENWRT_ROOTFS:-$t/rootfs.tar.gz}
if [ -z "${OPENWRT_ROOTFS:-}" ]; then
    curl -fsSL --proto '=https' --retry 2 -o "$fs" https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64-generic-targz-rootfs.tar.gz
fi
printf '%s  %s\n' d09cb68dd78a7f7b1c4ed788ad42162e07ec094b20f66b382cd4f91c9443970f "$fs" | sha256sum -c -
mkdir -p "$root/etc/init.d" "$root/tmp" "$root/dev" "$t/keys" "$root/var/lock" "$root/var/run"
tar -C "$root" -xzf "$fs" ./lib/ld-musl-x86_64.so.1 ./lib/libc.so ./lib/libgcc_s.so.1 \
    ./bin/busybox ./bin/sh ./bin/rm ./bin/grep ./usr/bin/flock ./usr/bin/awk ./usr/bin/cmp \
    ./sbin/uci ./lib/libuci.so.20250120 ./lib/libubox.so.20260213
: > "$root/dev/null"
# Mock only service/network boundaries. The package's actual hooks run in apk.
cat > "$root/etc/rc.common" <<'SH'
#!/bin/sh
echo "init $2" >> /events
case "$2" in
    running) [ -e /active ] ;;
    stop) rm -f /active ;;
    disable) rm -f /autostart ;;
    *) exit 1 ;;
esac
SH
cat > "$root/etc/init.d/rpcd" <<'SH'
#!/bin/sh
case "$1" in
    running) [ ! -e /rpcd-off ] ;;
    reload) echo rpcd >> /events ;;
    *) exit 1 ;;
esac
SH
cat > "$root/bin/nft" <<'SH'
#!/bin/sh
case "$*" in
    'list table inet ax3ctl') [ -e /table ] ;;
    'list tables') if [ -e /table ]; then echo 'table inet ax3ctl'; fi ;;
    '-s list table inet ax3ctl') echo 'table inet ax3ctl {}' ;;
    'delete table inet ax3ctl') echo down >> /events; rm -f /table ;;
    *) exit 1 ;;
esac
SH
printf '%s\n' '#!/bin/sh' 'echo "ip $*" >> /events' > "$root/bin/ip"
chmod +x "$root/etc/rc.common" "$root/etc/init.d/rpcd" "$root/bin/nft" "$root/bin/ip"
# Ephemeral trust scope: only these test transactions, never the host/device.
export APK_SIGN_KEY=$t/test.key OUT_DIR=$t/signed
openssl ecparam -name prime256v1 -genkey -noout -out "$APK_SIGN_KEY"
openssl pkey -in "$APK_SIGN_KEY" -pubout -out "$t/keys/test.pem"
./packaging/build.sh
AX3CTL_VERSION=0.2.0-r2 ./packaging/build.sh
pkg=$OUT_DIR/$file
"$APK" --keys-dir "$t/keys" verify "$pkg"
if "$APK" --keys-dir "$t/keys" verify "$t/first/$file" >/dev/null 2>&1; then exit 1; fi
apkroot() {
    unshare -Urnm "$APK" --root "$root" --keys-dir "$t/keys" --arch "$arch" --no-network "$@"
}
provides=''
for dep in $deps; do provides="$provides $dep=1"; done
"$APK" mkpkg --info name:test-base --info version:1-r1 --info arch:noarch --info "provides:${provides# }" --sign-key "$APK_SIGN_KEY" --output "$t/base.apk"
"$APK" mkpkg --info name:sing-box-extended --info version:1-r1 --info arch:"$arch" --sign-key "$APK_SIGN_KEY" --output "$t/core.apk"
apkroot add --initdb "$t/base.apk"
if apkroot add "$pkg" >"$t/error" 2>&1; then exit 1; fi
grep -q sing-box-extended "$t/error"
[ ! -e "$root/usr/bin/ax3ctl" ]
: > "$root/tmp/luci-indexcache.test"
apkroot add "$t/core.apk" "$pkg"
[ ! -e "$root/tmp/luci-indexcache.test" ] && [ ! -e "$root/etc/ax3ctl/config.json" ] || exit 1
[ "$(cat "$root/events")" = rpcd ]
cmp "$ROUTER_BIN" "$root/usr/bin/ax3ctl"
cmp root/etc/config/ax3ctl "$root/etc/config/ax3ctl"
if [ "$arch" = x86_64 ]; then
    # Real rpcd/ubusd in the verified x86 rootfs, including SIGHUP re-registration.
    mkdir "$t/owrt"
    tar -C "$t/owrt" --no-same-owner -xzf "$fs"
    "$APK" --keys-dir "$t/keys" extract --destination "$t/owrt" "$pkg"
    bwrap --ro-bind "$t/owrt" / --dev /dev --proc /proc --tmpfs /tmp \
        --unshare-all --uid 0 --gid 0 /bin/sh -e <<'SH'
mkdir -p /var/run/ubus
ubusd & bus=$!
sleep 1
rpcd & daemon=$!
check() {
    sleep 1
    methods=$(ubus -v list luci.ax3ctl)
    for method in status hardware editor_read editor_apply editor_check select set_enabled; do
        echo "$methods" | grep -q "\"$method\":" || exit 1
    done
    ubus call session access '{"ubus_rpc_session":"00000000000000000000000000000000","scope":"ubus","object":"luci.ax3ctl","function":"status"}' | grep -q '"access": false'
}
check
kill -HUP "$daemon"
check
kill "$daemon" "$bus"
echo 'OK: real OpenWrt rpcd plugin registration, SIGHUP and anonymous denial'
SH
fi
printf "config ax3ctl 'main'\n\toption enabled '1'\n\toption local 'keep'\n" > "$root/etc/config/ax3ctl"
printf '# local override\n' >> "$root/etc/ax3ctl/lan.nft"
printf '{}\n' > "$root/etc/ax3ctl/config.json"
touch "$root/active" "$root/autostart" "$root/table"
printf 'table inet ax3ctl {}\n' > "$root/var/run/ax3ctl.nft"
check_site() { (cd "$root/etc" && sha256sum config/ax3ctl ax3ctl/lan.nft ax3ctl/config.json); }
check_site > "$t/site"
apkroot add "$OUT_DIR/$arch/ax3ctl-0.2.0-r2.apk"
check_site | cmp - "$t/site"
[ -e "$root/active" ] && [ -e "$root/autostart" ] && [ -e "$root/table" ] || exit 1
printf 'rpcd\nrpcd\n' | cmp - "$root/events"
apkroot del ax3ctl
check_site | grep -v ' config/ax3ctl$' > "$t/kept"
grep -v ' config/ax3ctl$' "$t/site" | cmp - "$t/kept"
grep -q "option local 'keep'" "$root/etc/config/ax3ctl"
grep -q "option enabled '0'" "$root/etc/config/ax3ctl"
for path in active autostart table usr/bin/ax3ctl etc/init.d/ax3ctl usr/libexec/rpcd/luci.ax3ctl; do
    [ ! -e "$root/$path" ] || exit 1
done
grep -qx 'init stop' "$root/events"
grep -qx 'down' "$root/events"
[ "$(grep -cx rpcd "$root/events")" = 3 ]
: > "$root/events"
touch "$root/rpcd-off"
apkroot add "$pkg"
apkroot del ax3ctl
if grep -Eq 'rpcd|init (start|enable|stop)|down|^ip ' "$root/events"; then exit 1; fi
printf 'OK: signed %s add, upgrade, delete, config preservation and service hooks (mocked boundaries)\n' "$arch"
