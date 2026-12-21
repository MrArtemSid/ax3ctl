#!/bin/sh
# Reuse the network namespace and kernel fixtures in test-net.sh.
set -eu
if [ "$0" != /test ]; then exec sh "$(dirname "$0")/test-net.sh" power; fi
cd /work
power=/usr/libexec/ax3ctl-power
apply=/usr/libexec/ax3ctl-apply
init=/etc/init.d/ax3ctl
dns=/var/etc/dnsmasq.conf.test
printf 'original\n' >/etc/ax3ctl/config.json
cat >service <<'EOF'
#!/bin/sh
set -eu
cd /work
echo "${0##*/} $*" >>log
case "$0" in
    */sing-box) [ "$1" = check ] && [ ! -f badconfig ]; exit;;
    */sleep) rm -f reaping; exit 0;;
    */logger) exit 0;;
    */nslookup)
        [ ! -f no_dns ] || exit 1
        if [ -f failbackup ] && [ "$4" != 127.0.0.1 ]; then exit 1; fi
        printf 'Name: example.org\nAddress: 192.0.2.1\n'; exit;;
    /usr/bin/ax3ctl)
        [ "$1" = status ] || exit 2
        echo '{"running":true,"intercepted":true,"tproxy":true,"dns":true,"provider":true}'
        exit;;
esac
. /image/init.d/ax3ctl
procd_open_instance() { test "$1" = core; }
procd_set_param() { if [ "$1" = command ]; then test "$*" = 'command /usr/bin/ax3ctl run'; fi; }
procd_close_instance() {
    [ ! -f silent ] || return 0
    /usr/libexec/ax3ctl-net up || return 1
    id=$(cat last 2>/dev/null || echo 100); id=$((id+1)); echo "$id" >last
    mkdir -p "/proc/$id"
    ln -s /usr/bin/sing-box "/proc/$id/exe"
    printf '%s\0' /usr/bin/sing-box -D /etc/ax3ctl run -c /etc/ax3ctl/config.json --disable-color >"/proc/$id/cmdline"
    echo "$id" >running
    [ ! -f failstart ]
}
case "$1" in
    enable) touch autostart; test ! -f failenable;;
    disable) rm -f autostart; test ! -f faildisable;;
    enabled) test -f autostart;;
    running) test -f running;;
    start) start_service;;
    stop) test ! -f failstop || exit 1; rm -f running; service_stopped;;
    restart) action=restart; export action; "$0" stop; if grep -qx broken /etc/ax3ctl/config.json; then exit 1; fi; "$0" start;;
    *) exit 2;;
esac
EOF
chmod +x service
for cmd in /usr/bin/sing-box /usr/bin/ax3ctl nslookup sleep logger "$init"; do ln -s /work/service "$cmd"; done
on() { test "$(cat enabled)" = 1; test -f autostart; test -f running; test -f table; }
off() {
    test "$(cat enabled)" = 0
    for f in running autostart table staged rule-4 rule-6 route-4 route-6; do test ! -f "$f"; done
}
refuse() { if "$@"; then echo "FAIL: $scenario accepted"; exit 1; fi; }
echo 0 >enabled
"$init" start; off
printf 'no-resolv\nserver=127.0.0.1#5354\nserver=127.0.0.1#5055\n' >"$dns"
"$power" 1; on
"$power" 1; on
for scenario in no_dns pending faildisable failstop; do touch "$scenario"; refuse "$power" 0; on; rm "$scenario"; done
scenario=junk; refuse "$power" junk; on
"$power" 0; off
"$power" 0; off
echo 'PASS: default off, on/off, fallback DNS, dirty UCI, failed stop, invalid input'
"$power" 1; on
mkdir /tmp/dnsmasq.test.d
printf '# standard defaults\n' >/etc/dnsmasq.conf
printf 'conf-file=/etc/dnsmasq.conf\nconf-dir=/tmp/dnsmasq.test.d\nresolv-file=/tmp/resolv.conf.d/resolv.conf.auto\n' >"$dns"
"$power" 0 || { echo 'FAIL: independent dnsmasq refused'; exit 1; }; off
echo 'PASS: independent dnsmasq'
for scenario in failenable failcommit failstart silent noudp badconfig badnft alien unavailable malformed nonetstat; do
    touch "$scenario"; refuse "$power" 1; off; rm "$scenario"
    echo "PASS: $scenario"
done
scenario=existing-autostart
touch autostart failstart
refuse "$power" 1; test -f autostart
rm autostart failstart; off
for scenario in 'tcp 0 0 :::5354 :::* LISTEN 777/other' 'udp 0 0 127.0.0.1:12346 :::* -' 'tcp 0 0 0.0.0.0:19091 :::* LISTEN 777/other'; do
    echo "$scenario" >sockets; refuse "$power" 1; off; rm sockets
done
"$power" 1; on
"$init" start; on
scenario=failed-repair; touch failstart noudp; refuse "$power" 1; on; rm failstart noudp
"$init" stop; test -f table; test -f rule-6
"$init" start; on
touch pending; "$init" stop; test -f table; rm pending
"$init" start; on
scenario=unknown; mv enabled disabled; "$init" stop || :; test -f table; mv disabled enabled
"$init" start; on
for scenario in alien badargv; do
    case "$scenario" in
        alien) touch alien;;
        badargv) cmd=/proc/$(cat running)/cmdline; mv "$cmd" saved; echo other >"$cmd";;
    esac
    refuse "$power" 1; on
    case "$scenario" in alien) rm alien;; badargv) mv saved "$cmd";; esac
done
scenario=reaping; cp running reaping
"$init" restart; on
scenario=changed-table; cp table original; echo '# changed' >>table
: >log; refuse "$power" 0; on
if grep -q '^ax3ctl stop' log; then echo 'FAIL: stopped before checking ownership'; exit 1; fi
mv original table
echo 'PASS: conflicts, own PID, fail-closed restart'
revision() { sha256sum /etc/ax3ctl/config.json | cut -d' ' -f1; }
editor() {
    rc=0; echo "$2" | "$apply" "$1" "$3" || rc=$?
    [ "$rc" = "$4" ] || { echo "FAIL: $1 returned $rc, expected $4"; exit 1; }
}
rev=$(revision)
editor check candidate "$rev" 0
editor apply candidate stale 3
touch alien; editor apply candidate "$rev" 6; rm alien
test "$(revision)" = "$rev"
editor apply candidate "$rev" 0; on
grep -qx original /etc/ax3ctl/config.previous
editor apply broken "$(revision)" 4; on
grep -qx candidate /etc/ax3ctl/config.json
echo 'PASS: editor check, stale, conflict, apply, recovery'
scenario=dependent
printf 'no-resolv\nservers-file=/var/etc/upstreams\n' >"$dns"
echo 'server=127.0.0.1#5354' >/var/etc/upstreams
refuse "$power" 0; on
printf 'no-resolv\nserver=127.0.0.1#5354\n' >"$dns"
refuse "$power" 0; on
echo 'server=127.0.0.1#5055' >"$dns.other"; refuse "$power" 0; on; rm "$dns.other"
echo 'server=127.0.0.1#5053' >>"$dns"
touch failbackup; refuse "$power" 0; on; rm failbackup
"$power" 0; off
echo 'PASS: sole dependency, unrelated instance, verified alternative'
