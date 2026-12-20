#!/bin/sh
# Linux: run the real migration scripts against isolated OpenWrt command stubs.
set -eu
if [ "${1:-}" != inner ]; then
    cd "$(dirname "$0")"
    exec bwrap --unshare-all --die-with-parent --ro-bind /usr/bin /usr/bin --ro-bind /usr/lib /usr/lib \
        --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 --dev /dev --proc /proc \
        --ro-bind "$PWD/root/usr/libexec/ax3ctl-net" /usr/libexec/ax3ctl-net \
        --ro-bind "$PWD/restore-momo" /restore --ro-bind "$PWD/test-migration.sh" /test \
        --tmpfs /work --tmpfs /etc --chdir /work /bin/sh /test inner
fi
[ -r /restore ] && [ -r /test ] && [ "$PWD" = /work ] || exit 1
export PATH=/work:/usr/bin
mkdir /etc/init.d
cp /restore restore-momo
touch momo firewall import.json
cat >stub <<'EOF'
#!/bin/sh
set -eu
echo "${0##*/} $*" >>log
case "${0##*/}:$1" in
    ip:*)
        [ "$2 $3" = 'rule show' ] || exit 0
        echo '0: from all lookup local'
        case "$scenario:$1" in
            absent:*) ;;
            error:-6) exit 1;;
            spaces:*) printf '1025:\tfrom all fwmark 0x80/0xff lookup 1081 \n';;
            source:-4) echo '1025: from 192.0.2.1 fwmark 0x80/0xff lookup 1081';;
            conflict:-4) echo '1025: from all lookup 81'; echo "$rule";;
            duplicate:-6) echo "$rule"; echo "$rule";;
            *) echo "$rule";;
        esac;;
    nft:list) test -f table;;
    nft:*|uci:*|ax3ctl:disable) :;;
    momo:enable) if [ "$scenario" = respawn ]; then touch ax core; fi;;
    ax3ctl:stop)
        [ -f ax ] || exit 1
        case "$scenario" in
            failed) exit 1;;
            stuck) :;;
            orphan) rm ax;;
            delayed) touch stopping;;
            *) rm ax core;;
        esac;;
    momo:restart)
        touch legacy table
        if [ "$scenario" = reappeared ]; then touch ax core; fi;;
    sleep:*) if [ -f stopping ]; then rm stopping ax core; fi;;
    pidof:sing-box)
        if [ -f core ]; then echo 101; elif [ -f legacy ]; then echo 303; else exit 1; fi;;
    ubus:*)
        [ "$scenario" != unavailable ] || exit 1
        if [ "$scenario" = malformed ]; then echo '{'; exit 0; fi

        case "$*" in
            *'"ax3ctl"'*)
                if [ -f ax ]; then echo '{"ax3ctl":{"instances":{"core":{"running":true,"pid":101}}}}'
                elif [ "$scenario" = stopped ]; then echo '{"ax3ctl":{"instances":{"core":{"running":false}}}}'
                else echo '{}'; fi;;
            *'"momo"'*)
                if [ -f legacy ]; then echo '{"momo":{"instances":{"momo":{"running":true,"pid":202}}}}'
                else echo '{}'; fi;;
            *) exit 2;;
        esac;;
    jsonfilter:-e)
        expr=${2#@}
        value=$(jq -r "${expr:-.} | select(. != null)") || exit 1
        [ -n "$value" ] || exit 1
        echo "$value";;
    netstat:*)
        if [ -f core ]; then pid=101; elif [ -f legacy ]; then pid=303; else exit 1; fi
        for port in 12346 5354; do echo "tcp 0 0 :::${port} :::* LISTEN $pid/sing-box"; done;;
    *) exit 2;;
esac
EOF
chmod +x stub
for cmd in ip nft uci sleep pidof ubus jsonfilter netstat /etc/init.d/ax3ctl /etc/init.d/momo; do ln -s /work/stub "$cmd"; done
export scenario rule='1025: from all fwmark 0x80/0xff lookup 1081'
failed=0
check() {
    if "$@"; then echo "PASS: $scenario"; else echo "FAIL: $scenario ($result)"; failed=1; fi
}
net_result() {
    case "$scenario" in
        absent) [ "$result" = ok ] && [ "$(grep -c ' rule add pref 1025 ' log)" = 2 ];;
        spaces|exact) [ "$result" = ok ] && ! grep -q ' rule add ' log && grep -q '^nft -f ' log;;
        *) [ "$result" = refused ] && ! grep -Eq '^nft -f | rule add ' log;;
    esac
}
for scenario in exact absent spaces conflict duplicate source error; do
    : >log
    if /usr/libexec/ax3ctl-net up; then result=ok; else result=refused; fi
    check net_result
done
rollback_result() {
    case "$scenario" in
        reappeared)
            [ "$result" = refused ] && ! grep -q '^nft destroy' log && ! grep -q 'Momo restored' output
            return;;
        respawn)
            [ "$result" = refused ] && ! grep -Eq '^momo restart|^nft destroy' log && ! grep -q 'Momo restored' output
            return;;
        failed|stuck|orphan|unavailable|unknown|malformed)
            [ "$result" = refused ] && ! grep -Eq '^momo |^uci set momo|^nft destroy' log && ! grep -q 'Momo restored' output
            return;;
        early) [ -f expired ] && ! grep -q '^momo restart' log || return 1;;
        *) grep -q '^momo restart' log || return 1;;
    esac
    [ "$result" = ok ] && [ ! -f core ] && grep -q '^nft destroy table inet ax3ctl' log && grep -qx 'Momo restored' output
}
for scenario in normal delayed failed stuck orphan unavailable malformed early stopped stale unknown respawn reappeared; do
    rm -f ax core legacy table expired stopping
    touch armed
    case "$scenario" in
        early) touch legacy table;;
        stopped) :;;
        stale) touch table;;
        unknown) touch core table;;
        *) touch ax core; [ "$scenario" != stuck ] || touch table;;
    esac
    : >log
    if timeout 8 sh ./restore-momo timer >output 2>&1; then result=ok; else [ "$?" != 124 ] || exit 1; result=refused; fi
    check rollback_result
done
exit "$failed"
