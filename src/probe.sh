# Read-only OpenWrt snapshot. Emit only fixed keys and allowlisted choices.
exec 2>/dev/null
json() { jsonfilter -i "$cfg" -e "$1"; }
chain() { nft -n -s list chain inet "$1" "$2"; }
cfg=/etc/ax3ctl/config.json
[ "$(uci -q get ax3ctl.main.enabled)" = 1 ] && echo enabled

# procd records the launcher; exec preserves its PID, not its argv.
service=$(ubus call service list '{"name":"ax3ctl","verbose":true}') || service=
instance() { printf '%s\n' "$service" | jsonfilter -e "@.ax3ctl.instances$1"; }
pid=$(instance .core.pid)
case $pid in ''|0*|*[!0-9]*) pid=;; esac
sockets=
if [ -n "$pid" ] && [ "$(instance .core.running)" = true ] &&
    [ "$(instance '[*].running')" = true ] &&
    [ "$(instance '.core.command[*]')" = "$(printf '%s\n' /usr/bin/ax3ctl run)" ] &&
    [ "$(readlink /proc/"$pid"/exe)" = /usr/bin/sing-box ] &&
    [ "$(cat /proc/"$pid"/cmdline | tr '\000\n' '\n?'; echo .)" = "$(printf '%s\n' /usr/bin/sing-box -D /etc/ax3ctl run -c "$cfg" --disable-color .)" ]; then
    echo core
    sockets=$(netstat -lntup) || sockets=
fi
listener() {
    printf '%s\n' "$sockets" | awk -v owner="$pid/sing-box" -v addr="$1" -v proto="$2" '
        $4 == addr && $NF == owner && ($1 == proto || $1 == proto "6") &&
            (proto == "udp" || $6 == "LISTEN") {ok=1}
        END {exit !ok}'
}
listener :::12346 tcp && listener :::12346 udp && echo transparent
if listener :::5354 tcp && listener :::5354 udp; then
    echo dns
    reply=$(nslookup -type=A -timeout=2 example.org 127.0.0.1:5354) &&
        printf '%s\n' "$reply" | awk '/^Name:/ {answer=1} answer && /^Address: [0-9]+\./ {ok=1} END {exit !ok}' && echo answer
fi

# nft -n prints protocol numbers, -s omits changing packet counters.
lan=$(chain ax3ctl mangle_prerouting_lan) || lan=
printf '%s\n' "$lan" | awk '
    /hook prerouting priority (-151|mangle - 1);/ {print "priority"}
    /iifname != "br-lan" return$/ {lan=1}
    /meta mark & 0x0*10000 (== 0x0*10000|!= 0x0+) counter return$/ {bypass=1}
    /meta l4proto \{ (6, 17|tcp, udp) \} jump lan_tproxy$/ {
        if (lan) print "lan"
        if (bypass) print "bypass"
        exit
    }'
tproxy=$(chain ax3ctl lan_tproxy) || tproxy=
printf '%s\n' "$tproxy" | awk '
    /meta l4proto \{ (6, 17|tcp, udp) \} tproxy to :12346 meta mark set \(?meta mark & (0xffffff00\)? [|^]|0xffffff80\)? [|]) 0x0*80 counter accept$/ {ok=1}
    /^[[:space:]]*counter drop$/ {if (ok) print "tproxy"; exit}'
for family in 4 6; do
    rules=$(ip "-$family" rule show) && printf '%s\n' "$rules" | awk '
        $1 == "1025:" {count++}
        /^1025:[[:space:]]+from all fwmark 0x0*80\/0x0*ff lookup 1081[[:space:]]*$/ {ok=1}
        END {exit !(ok && count == 1)}' && echo "rule$family"
    routes=$(ip "-$family" route show table 1081) &&
        printf '%s\n' "$routes" | awk '/^local default dev lo([[:space:]]|$)/ {ok=1} END {exit !(ok && NR == 1)}' && echo "local$family"
done

if [ "$1" = pilot ] || [ "$1" = trace ]; then
    guard=$(chain fw4 ax3_warp_guard)
    rules=$(ip -6 rule show)
    for dev in am am_v6; do
        case $dev in
            am) via=6in4-henet; pref=1090; table=51820 ;;
            am_v6) via=wan; pref=1091; table=51821 ;;
        esac
        peer="network.@amneziawg_${dev}[0]"
        host=$(uci -q get "$peer.endpoint_host")
        port=$(uci -q get "$peer.endpoint_port")
        case $host in ''|*[!0-9a-fA-F:]*) continue;; *:*) ;; *) continue;; esac
        case $port in ''|*[!0-9]*) continue;; esac
        live=$(awg show "$dev" endpoints | awk '{print $2}')
        [ "$live" = "[$host]:$port" ] && echo "$dev.peer"
        ip -6 route get "$host" | awk -v d="$via" '{for(i=1;i<NF;i++) if($i=="dev" && $(i+1)==d) ok=1} END{exit !ok}' && echo "$dev.route"
        printf '%s\n' "$guard" | grep -Eq 'hook postrouting priority (99|srcnat - 1);' &&
            printf '%s\n' "$guard" | grep -Fq "iif 0 ip6 daddr $host udp dport $port oifname != \"$via\" counter drop" && echo "$dev.guard"
        printf '%s\n' "$rules" | grep -Eq "^$pref:.* oif $dev lookup $table( |$)" &&
            ip -6 route get 2606:4700:4700::1111 oif "$dev" | grep -Eq "dev $dev table $table( |$)" && echo "$dev.oif"
        if [ "$1" = trace ]; then
            body=$(curl -q -6 -fsS --noproxy '*' -m 8 --interface "if!$dev" https://www.cloudflare.com/cdn-cgi/trace) &&
                printf '%s\n' "$body" | grep -qx 'warp=on' &&
                printf '%s\n' "$body" | awk -v d="$dev" '/^loc=[A-Z][A-Z]$/{print d ".trace=" substr($0,5)}'
        fi
    done
    pre=$(chain fw4 ax3_bulk_pre)
    printf '%s\n' "$pre" | grep -Eq 'hook prerouting priority (-152|mangle - 2);' &&
        printf '%s\n' "$pre" | grep -Eq 'iifname "br-lan" .*ct direction (0|original) .*jump ax3_classify' && echo pilot
    chain fw4 ax3_classify | awk '
        /fib daddr oifname "wan" .*ct mark set ct mark \| 0x0*10000 meta mark set meta mark \| 0x0*10000$/ {
            if (/ip daddr @ax3_bulk4 /) print "bulk4"
            if (/ip6 saddr @ax3_pd6 .*ip6 daddr @ax3_bulk6 /) print "bulk6"
        }'
    nft -n list set inet fw4 ax3_pd6 | grep -q '/64' && echo pd
fi
[ "$(uci -q get 'firewall.@defaults[0].flow_offloading')" = 1 ] &&
    [ "$(uci -q get 'firewall.@defaults[0].flow_offloading_hw')" = 1 ] && echo hw
# Only loopback, never send a token to a controller URL taken verbatim from JSON.
api=$(json '@.experimental.clash_api.external_controller') || api=
secret=$(json '@.experimental.clash_api.secret') || secret=
case $secret in *[!0-9a-fA-F]*) secret=;; esac
if [ "$api" = 127.0.0.1:19091 ] && [ "${#secret}" = 64 ] && listener 127.0.0.1:19091 tcp; then
    echo controller
else
    secret=
fi

tags=$(json '@.outbounds[@.type="selector"].tag') || tags=
routes=$(json '@.route.rules[*].outbound') || routes=
warp=$(json '@.outbounds[@.tag="warp-v4"].tag') || warp=
for tag in svc-youtube svc-telegram svc-discord svc-github svc-github-api svc-ai; do
    printf '%s\n' "$tags" | grep -Fxq "$tag" && printf '%s\n' "$routes" | grep -Fxq "$tag" || continue
    echo "$tag"
    choices=$(json "@.outbounds[@.tag=\"$tag\"].outbounds[*]") || continue
    expected=block-check
    [ "$tag" != svc-github-api ] || expected=$(printf '%s\n' direct-out block-check)
    if [ "$tag" != svc-ai ] && [ "$warp" = warp-v4 ]; then
        expected=$(printf '%s\n' "$expected" warp-v4)
    fi
    [ "$choices" = "$expected" ] && echo "$tag.policy"
    [ -n "$secret" ] || continue
    body=$(printf 'Authorization: Bearer %s\n' "$secret" | curl -q -fsS -m 2 --max-filesize 131072 --noproxy '*' -H @- "http://127.0.0.1:19091/proxies/$tag") || continue
    now=$(printf '%s\n' "$body" | jsonfilter -e '@.now') || continue
    case $now in block-check|warp-v4|direct-out) ;; *) continue;; esac
    printf '%s\n' "$choices" | grep -Fxq "$now" && echo "$tag=$now"
done
echo done
