#!/bin/sh
# Private Linux namespace: commands and kernel/procd state are fixtures.
set -eu
if [ "${1:-}" != inner ]; then
    cd "$(dirname "$0")"
    exec bwrap --unshare-all --die-with-parent --ro-bind /usr/bin /bin --ro-bind /usr/lib /usr/lib \
        --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --tmpfs /proc \
        --ro-bind "$PWD/root/usr/libexec" /usr/libexec --ro-bind "$PWD/root/etc" /image \
        --ro-bind "$PWD/test-net.sh" /test --ro-bind "$PWD/test-power.sh" /power-test \
        --tmpfs /work --tmpfs /etc --tmpfs /var --tmpfs /tmp --tmpfs /usr/bin \
        --chdir /work /bin/sh /test inner "${1:-net}"
fi
[ -r /test ] && [ -r /image/init.d/ax3ctl ] && [ "$PWD" = /work ] || exit 1
export PATH=/work:/usr/bin:/bin
mkdir -p /etc/init.d /etc/ax3ctl /var/run /var/lock /var/etc
cp /image/ax3ctl/lan.nft /etc/ax3ctl/
rule='1025: from all fwmark 0x80/0xff lookup 1081'
route='local default dev lo scope host'
export fixture_rule="$rule" fixture_route="$route"
cat >stub <<'EOF'
#!/bin/sh
set -eu
cd /work
cmd=${0##*/}
echo "$cmd $*" >>log
case "$cmd" in
ip)
    family=$1; shift
    case "$*" in
        'rule show')
            [ ! -f "rule-error$family" ] || exit 1
            echo '0: from all lookup local'
            if [ -f "rule$family" ]; then cat "rule$family"; fi;;
        'route show table 1081')
            [ ! -f "route-error$family" ] || exit 2
            if [ -f "route$family" ]; then cat "route$family"; else
                echo 'Error: ipv6: FIB table does not exist.' >&2; exit 2
            fi;;
        'rule add pref 1025 fwmark 0x80/0xff lookup 1081')
            [ ! -f "fail-add$family" ] || exit 1
            echo "$fixture_rule" >>"rule$family";;
        'route add local default dev lo table 1081'|'route replace local default dev lo table 1081')
            echo "$fixture_route" >"route$family";;
        'rule del pref 1025 fwmark 0x80/0xff lookup 1081') rm "rule$family";;
        'route del local default dev lo table 1081') rm "route$family";;
        *) exit 2;;
    esac;;
nft)
    while [ "$1" = -s ] || [ "$1" = -n ]; do shift; done
    case "$*" in
        'list tables') if [ -f table ]; then echo 'table inet ax3ctl'; fi;;
        'list table inet ax3ctl')
            [ ! -f faildump ] || exit 1
            cat table 2>/dev/null;;
        'list ruleset')
            [ ! -f unreadable ] || exit 1
            if [ -f table ]; then cat table; fi
            if [ -f foreign ]; then cat foreign; fi;;
        '-c -f /etc/ax3ctl/lan.nft') test ! -f badnft;;
        '-f /etc/ax3ctl/lan.nft')
            [ ! -f failnft ] || exit 1
            awk 'NR > 2' "$2" >table;;
        'destroy table inet ax3ctl'|'delete table inet ax3ctl') rm -f table;;
        *) exit 2;;
    esac;;
mv)
    [ "$*" != '-f /var/run/ax3ctl.nft.new /var/run/ax3ctl.nft' ] || exit 1
    exec /bin/mv "$@";;
uci)
    case "$1:$2" in
        changes:ax3ctl) if [ -f pending ]; then echo dirty; fi;;
        -q:get) [ "$3" = ax3ctl.main.enabled ] && cat enabled 2>/dev/null;;
        -q:revert) rm -f staged;;
        set:ax3ctl.main.enabled=*) echo "${2##*=}" >staged;;
        commit:ax3ctl) [ ! -f failcommit ] || exit 1; mv staged enabled;;
        *) exit 2;;
    esac;;
pidof)
    [ "$1" = sing-box ] || exit 2
    if [ -f reaping ]; then cat reaping; exit 0; fi
    if [ -f alien ]; then echo 202; fi
    if [ -f running ]; then cat running; else [ -f alien ]; fi;;
ubus)
    [ ! -f unavailable ] || exit 1
    if [ -f malformed ]; then echo '{'; elif [ -f running ]; then
        printf '{"ax3ctl":{"instances":{"core":{"pid":%s,"running":true,"command":["/usr/bin/ax3ctl","run"]}}}}\n' "$(cat running)"
    else echo '{}'; fi;;
jsonfilter) expr=${2#@}; jq -er "${expr:-.}";;
netstat)
    [ "$*" = -lntup ] && [ ! -f nonetstat ] || exit 1
    if [ -f sockets ]; then cat sockets; fi
    if [ -f running ]; then
        pid=$(cat running)
        for port in 12346 5354; do
            echo "tcp 0 0 :::${port} :::* LISTEN $pid/sing-box"
            if [ ! -f noudp ]; then echo "udp 0 0 :::${port} :::* $pid/sing-box"; fi
        done
        echo "tcp 0 0 127.0.0.1:19091 0.0.0.0:* LISTEN $pid/sing-box"
    fi;;
*) exit 2;;
esac
EOF
chmod +x stub
for cmd in uci ip nft ubus pidof netstat jsonfilter; do ln -s /work/stub "$cmd"; done
net=/usr/libexec/ax3ctl-net
if [ "$2" = power ]; then . /power-test; exit; fi
refuse() { if "$@"; then echo "FAIL: $scenario accepted: $*"; exit 1; fi; }
no_changes() {
    if grep -Eq '^nft (-f|destroy|delete)| (rule|route) (add|del|replace)' log; then
        echo "FAIL: $scenario changed network state"; exit 1
    fi
}
echo 1 >enabled
"$net" up
[ "$(grep -c ' rule add pref 1025 ' log)" = 2 ]
echo 'PASS: absent'
for scenario in exact spaces conflict duplicate source error route-error extra-route wrong-device wrong-metric other-pref mark; do
    echo "$rule" >rule-4; echo "$rule" >rule-6
    echo "$route" >route-4; echo 'local default dev lo metric 1024 pref medium' >route-6
    rm -f rule-error-6 route-error-6
    case "$scenario" in
        exact) ;;
        spaces) printf '1025:\tfrom all fwmark 0x80/0xff lookup 1081 \n' >rule-4;;
        conflict) echo '1025: from all lookup 81' >>rule-4;;
        duplicate) echo "$rule" >>rule-6;;
        source) echo '1025: from 192.0.2.1 fwmark 0x80/0xff lookup 1081' >rule-4;;
        error) touch rule-error-6;;
        route-error) touch route-error-6; rm -f rule-4 route-4;;
        extra-route) echo 'default dev wan' >>route-6;;
        wrong-device) echo 'local default dev lo1' >route-6;;
        wrong-metric) echo 'local default dev lo metric 300 pref medium' >route-6;;
        other-pref) echo '1090: from all lookup 1081' >>rule-6;;
        mark) echo '1024: from all fwmark 0x80/0xff lookup 23' >>rule-4;;
    esac
    : >log
    case "$scenario" in
        exact|spaces)
            "$net" up
            if grep -q ' rule add ' log; then exit 1; fi
            grep -q '^nft -f ' log;;
        *) refuse "$net" up; echo 0 >enabled; refuse "$net" down; echo 1 >enabled; no_changes;;
    esac
    echo "PASS: $scenario"
done
echo "$rule" >rule-4; echo "$rule" >rule-6
scenario='enabled stop'; : >log; refuse "$net" down; no_changes
scenario='changed table'; cp table saved; echo ' # altered' >>table
: >log; refuse "$net" up; echo 0 >enabled; refuse "$net" down; no_changes
mv saved table
"$net" down; "$net" down
clean() { for f in table rule-4 rule-6 route-4 route-6; do test ! -e "$f"; done; }
clean
echo 1 >enabled
for scenario in fail-add-6 failnft badnft; do
    : >log; touch "$scenario"; refuse "$net" up; clean; rm "$scenario"
    if grep -Eq '^nft (destroy|delete)' log; then echo "FAIL: $scenario deleted table"; exit 1; fi
done
for scenario in faildump mv; do
    case "$scenario" in faildump) touch faildump;; mv) ln -s /work/stub mv;; esac
    : >log; refuse "$net" up
    grep -q '^nft -f ' log
    grep -q '^nft -s list table inet ax3ctl' log
    if [ "$scenario" = mv ]; then grep -q '^mv -f /var/run/ax3ctl.nft.new ' log; fi
    awk '/^nft delete table inet ax3ctl$/ {deleted=1}
         / (rule|route) del / && !deleted {exit 1}
         END {if (!deleted) exit 1}' log || { echo "FAIL: $scenario rollback order"; exit 1; }
    clean; test ! -e /var/run/ax3ctl.nft; test ! -e /var/run/ax3ctl.nft.new
    rm "$scenario"
    echo "PASS: first activation rollback on $scenario failure"
done
scenario='failed snapshot refresh'
"$net" up; rm route-6; ln -s /work/stub mv
: >log; refuse "$net" up; rm mv
grep -q '^mv -f /var/run/ax3ctl.nft.new ' log
if grep -Eq '^nft (destroy|delete)| (rule|route) del ' log; then echo "FAIL: $scenario removed policy"; exit 1; fi
cmp table /var/run/ax3ctl.nft; test -s route-6
echo 0 >enabled; "$net" down; clean; echo 1 >enabled
for scenario in alien nonetstat unreadable foreign table rule-4 route-6 sockets; do
    case "$scenario" in
        table) echo 'table inet ax3ctl { chain unrelated { } }' >table;;
        foreign) printf 'table ip other {\n tcp dport 443 tproxy to :2345\n}\n' >foreign;;
        rule-4) echo "$rule" >rule-4;;
        route-6) echo "$route" >route-6;;
        sockets) echo 'udp 0 0 :::5354 :::* 404/other' >sockets;;
        *) touch "$scenario";;
    esac
    : >log; refuse "$net" up
    case "$scenario" in
        table|rule-4|route-6) echo 0 >enabled; refuse "$net" down; echo 1 >enabled;;
    esac
    no_changes; rm "$scenario"
done
echo 'tcp 0 0 :::123460 :::* LISTEN 404/other' >sockets
"$net" up; echo 0 >enabled; "$net" down; clean
echo 'PASS: ownership, rollback, enabled guard, interception and sockets'
