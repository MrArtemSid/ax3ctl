# Synthetic OpenWrt commands; no SSH or access to a network.
mode=$1
token=$(printf '%064d' 1)
uci() {
    case "$fault:$3" in ax-basic:network.*) return 1;; esac
    case "$3" in
        ax3ctl.main.enabled) [ "$fault" = ax-disabled ] && echo 0 || echo 1;;
        network.*am_v6*.endpoint_host) echo 2001:db8::2;;
        network.*am*.endpoint_host) echo 2001:db8::1;;
        *.endpoint_port) echo 2408;;
        firewall.*) echo 1;;
        *) return 1;;
    esac
}
awg() { case "$2" in am) echo 'SECRET [2001:db8::1]:2408';; am_v6) echo 'SECRET [2001:db8::2]:2408';; esac; }
ip() {
    case "$fault:$*" in 'route:-6 route get 2001:db8::1') echo 'dev wan'; return;; 'ax-basic:-6 route get '*) return 1;; esac
    case "$*" in
        '-6 route get 2001:db8::1') echo '2001:db8::1 dev 6in4-henet src 2001:db8::f';;
        '-6 route get 2001:db8::2') echo '2001:db8::2 dev wan src 2001:db8::a';;
        '-4 rule show'|'-6 rule show')
            [ "$1" = -6 ] && [ "$fault" != oif ] && [ "$fault" != ax-basic ] && printf '1090: from all oif am lookup 51820\n1091: from all oif am_v6 lookup 51821\n'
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
readlink() {
    [ "$1" = /proc/123/exe ] && [ "$fault" != ax-exe ] && echo /usr/bin/sing-box;
}
cat() {
    [ "$1" = /proc/123/cmdline ] || return 1
    conf=/etc/ax3ctl/config.json
    [ "$fault" = ax-config ] && conf=/etc/other.json
    printf '%s\000' /usr/bin/sing-box -D /etc/ax3ctl run -c "$conf" --disable-color
    if [ "$fault" = ax-extra ]; then printf '\000'; fi
}
ubus() {
    [ "$*" = 'call service list {"name":"ax3ctl","verbose":true}' ] || return 1
    [ "$fault" != ax-dead ] || return 1
    echo ax3ctl
}
netstat() {
    [ "$*" = -lntup ] || return 1
    for port in 5354 12346; do
        [ "$fault" = "no-tcp-$port" ] || echo "tcp 0 0 :::${port} :::* LISTEN 123/sing-box"
        [ "$fault" = "no-udp-$port" ] || echo "udp 0 0 :::${port} :::* 123/sing-box"
        echo "udp 0 0 :::${port} :::* 1123/sing-box"
    done
    case $fault in
        foreign-api) echo 'tcp 0 0 127.0.0.1:19091 0.0.0.0:* LISTEN 1234/sing-box';;
        public-api) echo 'tcp 0 0 0.0.0.0:19091 0.0.0.0:* LISTEN 123/sing-box';;
        *) echo 'tcp 0 0 127.0.0.1:19091 0.0.0.0:* LISTEN 123/sing-box';;
    esac
    if [ "$fault" = sockets-error ]; then return 1; fi
}
nslookup() {
    [ "$*" = '-type=A -timeout=2 example.org 127.0.0.1:5354' ] || return 1
    printf 'Server: 127.0.0.1\nAddress: 127.0.0.1:5354\n\n'
    [ "$fault" = dns-empty ] || printf 'Name: example.org\nAddress: 192.0.2.1\n'
    [ "$fault" != dns-error ]
}
nft() {
    case "$fault:$*" in
        ax-basic:*'inet fw4 '*|guard:*ax3_warp_guard|pd:*ax3_pd6|bulk:*ax3_classify) return 1;;
        ax-no-table:*'inet ax3ctl '*) return 1;;
    esac
    case "$*" in
        *'inet ax3ctl lan_tproxy')
            port=12346
            [ "$fault" = ax-port ] && port=123460
            mask='0xffffff00 |'
            [ "$fault" = ax-normalized ] && mask='0xffffff80 |'
            [ "$fault" = ax-toggle ] && mask='0xffffff80 ^'
            echo "meta l4proto { 6, 17 } tproxy to :$port meta mark set meta mark & $mask 0x00000080 counter accept"
            [ "$fault" = fail-open ] || echo 'counter drop';;
        *ax3_warp_guard) printf '%s\n' 'type filter hook postrouting priority 99; policy accept;' 'iif 0 ip6 daddr 2001:db8::1 udp dport 2408 oifname != "6in4-henet" counter drop' 'iif 0 ip6 daddr 2001:db8::2 udp dport 2408 oifname != "wan" counter drop';;
        *'inet ax3ctl mangle_prerouting_lan')
            case $fault in
                ax-priority) echo 'type filter hook prerouting priority -150; policy accept;';;
                ax-named) echo 'type filter hook prerouting priority mangle - 1; policy accept;';;
                *) echo 'type filter hook prerouting priority -151; policy accept;';;
            esac
            [ "$fault" = no-lan ] || echo 'iifname != "br-lan" return'
            bypass='meta mark & 0x00010000 == 0x00010000 counter return'
            case $fault in ax-basic|ax-mark|mark) ;; *) echo "$bypass";; esac
            [ "$fault" = no-jump ] || echo 'meta l4proto { 6, 17 } jump lan_tproxy'
            if [ "$fault" = ax-mark ]; then echo "$bypass"; fi;;
        *ax3_bulk_pre) printf '%s\n' 'type filter hook prerouting priority -152; policy accept;' 'iifname "br-lan" ether saddr 02:00:00:00:01:68 ct direction 0 meta l4proto { 6, 17 } th dport { 80, 443 } jump ax3_classify';;
        *ax3_classify) for set in 'ip daddr @ax3_bulk4' 'ip6 saddr @ax3_pd6 ip6 daddr @ax3_bulk6'; do echo "$set fib daddr oifname \"wan\" counter ct mark set ct mark | 0x00010000 meta mark set meta mark | 0x00010000"; done;;
        *ax3_pd6) echo 'elements = { 2001:db8:1::/64 timeout 1h }';;
    esac
}
jsonfilter() {
    case "$1" in
        -i) [ "$2" = /etc/ax3ctl/config.json ] || return 1;;
        -e) read -r input || return 1
            case "$input:$2" in
                'ax3ctl:@.ax3ctl.instances.core.running') [ "$fault" = ax-stopped ] && echo false || echo true;;
                'ax3ctl:@.ax3ctl.instances[*].running')
                    [ "$fault" = ax-stopped ] && echo false || echo true
                    if [ "$fault" = ax-second ]; then echo true; fi;;
                'ax3ctl:@.ax3ctl.instances.core.pid') echo 123;;
                'ax3ctl:@.ax3ctl.instances.core.command[*]')
                    [ "$fault" = ax-command ] && echo /usr/bin/other || echo /usr/bin/ax3ctl
                    echo run;;
                *:@.now) echo "$input";;
                *) return 1;;
            esac
            return;;
    esac
    case "$4" in
        *external_controller*)
            case $fault in
                ax-offline) return 1;;
                ax-public) echo 0.0.0.0:19091;;
                ax-wrong-port) echo 127.0.0.1:9090;;
                *) echo 127.0.0.1:19091;;
            esac;;
        *secret*)
            case $fault in
                ax-no-secret) return 1;;
                ax-bad-secret) printf 'SECRET\nextra-header: x\n';;
                *) echo "$token";;
            esac;;
        '@.outbounds[@.tag="warp-v4"].tag')
            case $fault in ax-basic|not-configured) return 1;; *) echo warp-v4;; esac;;
        *'.outbounds[*]')
            case "$4:$fault" in *svc-github-api*|*svc-ai*:ax-selector|*svc-ai*:unsafe-list|*svc-github*:direct) echo direct-out;; esac
            echo block-check
            case "$4:$fault" in *:ax-basic|*:not-configured|*svc-ai*:*) ;; *) echo warp-v4;; esac;;
        '@.outbounds[@.type="selector"].tag'|'@.route.rules[*].outbound')
            printf 'svc-%s\n' youtube telegram discord github github-api
            case "$fault:$4" in missing-tag:*selector*|missing-rule:*route*) ;; *) echo svc-ai;; esac;;
        *) return 1;;
    esac
}
curl() {
    case "$*" in
        *"$token"*) return 1;;
        *cdn-cgi*) [ "$mode" = trace ] || return 1; echo warp=on; case "$fault:$*" in country:*|*am_v6*) echo loc=RU;; *) echo loc=NL;; esac; return;;
        *'-H @- http://127.0.0.1:19091/proxies/'*)
            read -r auth && [ "$auth" = "Authorization: Bearer $token" ] || return 1;;
        *) return 1;;
    esac
    case "$fault:$*" in
        api:*) return 1;;
        ax-api-error:*) echo block-check; return 1;;
        unknown:*svc-ai) echo SECRET;;
        ax-selector:*svc-ai|direct:*svc-github) echo direct-out;;
        selector:*svc-ai) echo warp-v4;;
        ax-basic:*svc-youtube) echo block-check;;
        *:*/svc-youtube) echo warp-v4;;
        *:*/svc-github-api) echo direct-out;;
        *) echo block-check;;
    esac
}
