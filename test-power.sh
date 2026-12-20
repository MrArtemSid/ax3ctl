#!/bin/sh
# Run with bwrap on Linux. Only the private tmpfs in this namespace is writable.
set -eu
if [ "${1:-}" != inner ]; then
    cd "$(dirname "$0")"
    exec bwrap --unshare-all --die-with-parent --ro-bind /usr /usr --symlink usr/bin /bin \
        --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc \
        --ro-bind "$PWD/root/usr/libexec/ax3ctl-power" /power \
        --ro-bind "$PWD/test-power.sh" /test --tmpfs /work --tmpfs /etc --tmpfs /var \
        --chdir /work /bin/sh /test inner
fi
[ -r /power ] && [ -r /test ] && [ "$PWD" = /work ] || exit 1
export PATH=/work:/usr/bin
mkdir -p /etc/init.d /var/etc
printf 'server=127.0.0.1#5055\n' >/var/etc/dnsmasq.conf.test
cat >stub <<'EOF'
#!/bin/sh
set -eu
case "${0##*/}:$1" in
    uci:changes) if [ -f pending ]; then echo dirty; fi;;
    uci:-q) case "$3" in momo.config.enabled) cat momo;; ax3ctl.main.enabled) cat enabled;; *) exit 2;; esac;;
    uci:set) echo "${2##*=}" >staged;;
    uci:commit) mv staged enabled;;
    nft:list) if [ "$2" = tables ]; then [ ! -f intercepted ] || echo 'table inet ax3ctl'; else test -f intercepted; fi;;
    nft:-c|sing-box:check) test ! -f badconfig;;
    nslookup:*) [ ! -f no_dns ] && echo 'Name: example.org';;
    ip:*) exit 0;;
    ax3ctl:enable) touch autostart;;
    ax3ctl:disable) rm -f autostart;;
    ax3ctl:enabled) test -f autostart;;
    ax3ctl:running) test -f running;;
    ax3ctl:stop) test ! -f failstop || exit 1; rm -f running intercepted;;
    ax3ctl:start) touch running intercepted;;
    *) exit 2;;
esac
EOF
chmod +x stub
for cmd in uci nft ip sing-box nslookup /etc/init.d/ax3ctl; do ln -s /work/stub "$cmd"; done
on() { test "$(cat enabled)" = 1; test -f autostart; test -f running; test -f intercepted; }
off() { test "$(cat enabled)" = 0; test ! -f autostart; test ! -f running; test ! -f intercepted; }
refuse() { if sh /power "$1"; then exit 1; fi; }
echo 0 >momo
echo 1 >enabled
touch autostart running intercepted
sh /power 1; on
for error in no_dns pending failstop; do touch "$error"; refuse 0; on; rm "$error"; done
refuse junk; on
sh /power 0; off
sh /power 0; off
echo 1 >momo; refuse 1; off
echo 0 >momo; touch badconfig; refuse 1; off; rm badconfig
sh /power 1; on
echo 'PASS: on/off, idempotence, fallback DNS, dirty UCI, failed stop, invalid input, Momo and invalid config'
