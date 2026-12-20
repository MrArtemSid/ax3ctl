# Synthetic OpenWrt commands; no SSH or access to a network.
mode=$1
case $fault in ax-*) ax=1;; *) ax=0;; esac
uci() {
    case "$3" in
        ax3ctl.main.enabled) [ "$fault" = ax-disabled ] && echo 0 || echo "$ax";;
        momo.config.enabled) [ "$ax" = 1 ] && [ "$fault" != ax-both ] && echo 0 || echo 1;;
        network.*am_v6*.endpoint_host) echo 2001:db8::2;;
        network.*am*.endpoint_host) echo 2001:db8::1;;
        *.endpoint_port) echo 2408;;
        momo.config.profile) echo file:ax3-services.json;;
        momo.proxy.bypass_fwmark) echo 0x10000/0x10000;;
        *) echo 1;;
    esac
}
awg() { case "$2" in am) echo 'SECRET [2001:db8::1]:2408';; am_v6) echo 'SECRET [2001:db8::2]:2408';; esac; }
ip() {
    case "$fault:$*" in 'route:-6 route get 2001:db8::1') echo 'dev wan'; return;; 'oif:-6 rule show') return 1;; esac
    case "$*" in
        '-6 route get 2001:db8::1') echo '2001:db8::1 dev 6in4-henet src 2001:db8::f';;
        '-6 route get 2001:db8::2') echo '2001:db8::2 dev wan src 2001:db8::a';;
        '-4 rule show'|'-6 rule show')
            [ "$1" = -6 ] && printf '1090: from all oif am lookup 51820\n1091: from all oif am_v6 lookup 51821\n'
            case "$fault:$1" in
                ax-rule4:-4) echo '1025: from all fwmark 0x80/0xffff lookup 1081';;
                ax-rule6:-6) echo '1026: from all fwmark 0x80/0xff lookup 1081';;
                ax-old-table:*) echo '1025: from all fwmark 0x80/0xff lookup 81';;
                *)
                    if [ "$fault:$1" = ax-conflict:-4 ]; then echo '1025: from all fwmark 0x80/0xff lookup 81'; fi
                    printf '1025:\tfrom all fwmark 0x80/0xff lookup 1081 \n';;
            esac;;
        '-4 route show table 1081'|'-6 route show table 1081')
            case "$fault:$1" in
                ax-route4:-4) echo 'default dev lo';;
                ax-route6:-6) echo 'local default dev lo1';;
                *) echo 'local default dev lo metric 1024 pref medium';;
            esac;;
        *' oif am') echo 'dev am table 51820';;
        *' oif am_v6') echo 'dev am_v6 table 51821';;
    esac
}
pidof() { echo 123; }
readlink() {
    [ "$1" = /proc/123/exe ] && [ "$fault" != ax-exe ] && echo /usr/bin/sing-box;
}
cat() {
    [ "$1" = /proc/123/cmdline ] || return 1
    conf=/etc/ax3ctl/config.json
    [ "$fault" = ax-config ] && conf=/etc/momo/run/config.json
    printf '%s\000' /usr/bin/sing-box -D /etc/ax3ctl run -c "$conf" --disable-color
}
ubus() {
    case "$*" in
        'call service list '*ax3ctl*) [ "$ax" = 1 ] && [ "$fault" != ax-dead ] && echo ax3ctl || echo empty;;
        'call service list '*momo*) [ "$ax" = 0 ] || [ "$fault" = ax-momo-live ] && echo momo || echo empty;;
        *) return 1;;
    esac
}
nft() {
    case "$fault:$*" in
        guard:*ax3_warp_guard|pd:*ax3_pd6) return 1;;
        mark:*mangle_prerouting_lan|ax-mark:*mangle_prerouting_lan) printf 'type filter hook prerouting priority -151; policy accept;\njump lan_tproxy\nmeta mark & 0x00010000 == 0x00010000 counter return\n'; return;;
        ax-no-table:*'inet ax3ctl '*|ax-dead:*'inet ax3ctl '*) return 1;;
    esac
    case "$*" in
        'list tables')
            echo 'table inet fw4'
            case $fault in ax-no-table|ax-dead) ;; ax-*) echo 'table inet ax3ctl';; esac
            if [ "$ax" = 0 ] || [ "$fault" = ax-momo-table ]; then echo 'table inet momo'; fi;;
        *'inet ax3ctl lan_tproxy')
            [ "$fault" = ax-port ] && echo 'tproxy to :123460' || echo 'meta l4proto { 6, 17 } tproxy to :12346 accept';;
        *ax3_warp_guard) printf '%s\n' 'type filter hook postrouting priority 99; policy accept;' 'iif 0 ip6 daddr 2001:db8::1 udp dport 2408 oifname != "6in4-henet" counter drop' 'iif 0 ip6 daddr 2001:db8::2 udp dport 2408 oifname != "wan" counter drop';;
        *mangle_prerouting_lan)
            case "$ax:$*" in 1:*'inet ax3ctl '*|0:*'inet momo '*) ;; *) return 1;; esac
            case $fault in
                ax-priority) echo 'type filter hook prerouting priority -150; policy accept;';;
                ax-named) echo 'type filter hook prerouting priority mangle - 1; policy accept;';;
                ax-*) echo 'type filter hook prerouting priority -151; policy accept;';;
            esac
            printf 'meta mark & 0x00010000 == 0x00010000 counter return\njump lan_tproxy\n';;
        *ax3_bulk_pre) printf '%s\n' 'type filter hook prerouting priority -152; policy accept;' 'iifname "br-lan" ether saddr 02:00:00:00:01:68 ct direction 0 meta l4proto { 6, 17 } th dport { 80, 443 } jump ax3_classify';;
        *ax3_classify) for set in 'ip daddr @ax3_bulk4' 'ip6 saddr @ax3_pd6 ip6 daddr @ax3_bulk6'; do echo "$set fib daddr oifname \"wan\" counter ct mark set ct mark | 0x00010000 meta mark set meta mark | 0x00010000"; done;;
        *ax3_pd6) echo 'elements = { 2001:db8:1::/64 timeout 1h }';;
    esac
}
jsonfilter() {
    case "$1" in
        -i) case "$ax:$2" in 1:/etc/ax3ctl/config.json|0:/etc/momo/run/config.json) ;; *) return 1;; esac;;
        -e) read -r input || return 1
            case "$input:$2" in
                'ax3ctl:@.ax3ctl.instances[*].running'|'momo:@.momo.instances[*].running') echo true;;
                'ax3ctl:@.ax3ctl.instances.core.pid') echo 123;;
                'ax3ctl:@.ax3ctl.instances[*].command[*]')
                    [ "$fault" = ax-command ] && echo /usr/bin/other || echo /usr/bin/ax3ctl
                    echo run;;
                *:@.now) echo "$input";;
                *) return 1;;
            esac
            return;;
    esac
    case "$*" in
        *external_controller*)
            case $fault in
                offline|ax-offline) return 1;;
                ax-public) echo 0.0.0.0:19091;;
                ax-wrong-port) echo 127.0.0.1:9090;;
                ax-*) echo 127.0.0.1:19091;;
                *) echo 127.0.0.1:9090;;
            esac;;
        *svc-github-api*default*) echo direct-out;;
        *default*) echo block-check;;
        *secret*)
            case $fault in
                ax-no-secret) return 1;;
                ax-bad-secret) printf 'SECRET\nextra-header: x\n';;
                *) echo SECRET;;
            esac;;
        *) printf 'svc-%s\n' youtube telegram discord github github-api ai;;
    esac
}
curl() {
    if [ "$fault" = api ]; then return 1; fi
    if [ "$fault" = ax-api-error ]; then echo block-check; return 1; fi
    case "$*" in
        *SECRET*) return 1;;
        *'/proxies/'*)
            [ "$ax" = 0 ] || {
                case "$*" in *'http://127.0.0.1:19091/proxies/'*) ;; *) return 1;; esac
                read -r auth && [ "$auth" = 'Authorization: Bearer SECRET' ] || return 1
            };;
    esac
    case "$*" in
        *cdn-cgi*) [ "$mode" = trace ] || exit 99; echo warp=on; case "$fault:$*" in country:*|*am_v6*) echo loc=RU;; *) echo loc=NL;; esac;;
        *svc-ai*) if [ "$fault" = selector ] || [ "$fault" = ax-selector ]; then echo direct-out; else echo block-check; fi;;
        *svc-youtube*) [ "$ax" = 1 ] && echo warp-v4 || echo block-check;;
        *svc-github-api*) echo direct-out;;
        *) echo block-check;;
    esac
}
