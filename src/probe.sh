# Read-only OpenWrt snapshot. Emit only fixed keys and allowlisted choices.
exec 2>/dev/null
json() { jsonfilter -i "$cfg" -e "$1"; }
chain() { nft -n -s list chain inet "$1" "$2"; }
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
enabled=$(uci -q get ax3ctl.main.enabled)
momo=$(uci -q get momo.config.enabled)
service=$(ubus call service list '{"name":"ax3ctl","verbose":true}')
running=$(printf '%s\n' "$service" | jsonfilter -e '@.ax3ctl.instances[*].running')
tables=$(nft list tables) || tables=
# Prefer AX3CTL intent even after a crash. A live instance or leftover table
# also prevents a false healthy Momo rollback.
if [ "$enabled" = 1 ] || printf '%s\n' "$running" | grep -qx true ||
        printf '%s\n' "$tables" | grep -qx 'table inet ax3ctl'; then
    echo ax3ctl
    owner=ax3ctl
    cfg=/etc/ax3ctl/config.json
    [ "$enabled" = 1 ] && echo enabled
    [ "$momo" = 0 ] && echo momo_disabled
    if legacy=$(ubus call service list '{"name":"momo"}') && [ -n "$legacy" ]; then
        printf '%s\n' "$legacy" | jsonfilter -e '@.momo.instances[*].running' | grep -qx true || echo momo_stopped
    fi
    [ -n "$tables" ] && ! printf '%s\n' "$tables" | grep -qx 'table inet momo' && echo no_momo_table
    # procd records the launcher; exec preserves its PID, not its argv.
    argv=$(printf '%s\n' "$service" | jsonfilter -e '@.ax3ctl.instances[*].command[*]')
    pid=$(printf '%s\n' "$service" | jsonfilter -e '@.ax3ctl.instances.core.pid')
    case $pid in ''|*[!0-9]*) pid=;; esac
    core_ready=0
    if [ "$running" = true ] && [ -n "$pid" ] &&
        [ "$argv" = "$(printf '%s\n' /usr/bin/ax3ctl run)" ] &&
        [ "$(readlink /proc/"$pid"/exe)" = /usr/bin/sing-box ] &&
        [ "$(cat /proc/"$pid"/cmdline | tr '\000' '\n')" = "$(printf '%s\n' /usr/bin/sing-box -D /etc/ax3ctl run -c "$cfg" --disable-color)" ]; then
        core_ready=1
        echo core
    fi
    chain ax3ctl lan_tproxy | grep -Eq '(^|[[:space:]])tproxy to :12346([[:space:]]|$)' && echo tproxy
    for family in 4 6; do
        ip "-$family" rule show | awk '
            $1 == "1025:" {count++}
            /^1025:[[:space:]]+from all fwmark 0x0*80\/0x0*ff lookup 1081([[:space:]]|$)/ {ok=1}
            END {exit !(ok && count == 1)}' && echo "rule$family"
        ip "-$family" route show table 1081 | grep -Eq '^local default dev lo([[:space:]]|$)' && echo "local$family"
    done
else
    owner=momo
    cfg=/etc/momo/run/config.json
    [ "$(uci -q get momo.config.profile)" = file:ax3-services.json ] && echo profile
    [ "$momo" = 1 ] && pidof sing-box >/dev/null && echo core
    uci -q get momo.proxy.bypass_fwmark | grep -Eq '(^| )0x0*10000/0x0*10000( |$)' && echo mark
fi
chain "$owner" mangle_prerouting_lan | awk '
    /hook prerouting priority (-151|mangle - 1);/ {print "priority"}
    /jump lan_tproxy([[:space:]]|$)/ {jump=1; exit}
    /meta mark & 0x0*10000 (== 0x0*10000|!= 0x0+) counter return/ {ok=1}
    END {if (ok && jump) print "bypass"}'
pre=$(chain fw4 ax3_bulk_pre)
printf '%s\n' "$pre" | grep -Eq 'hook prerouting priority (-152|mangle - 2);' &&
    printf '%s\n' "$pre" | grep -Eq 'iifname "br-lan" .*ct direction (0|original) .*jump ax3_classify' && echo pilot
chain fw4 ax3_classify | awk '
    /fib daddr oifname "wan" .*ct mark set ct mark \| 0x0*10000 meta mark set meta mark \| 0x0*10000$/ {
        if (/ip daddr @ax3_bulk4 /) print "bulk4"
        if (/ip6 saddr @ax3_pd6 .*ip6 daddr @ax3_bulk6 /) print "bulk6"
    }'
nft -n list set inet fw4 ax3_pd6 | grep -q '/64' && echo pd
[ "$(uci -q get 'firewall.@defaults[0].flow_offloading')" = 1 ] &&
    [ "$(uci -q get 'firewall.@defaults[0].flow_offloading_hw')" = 1 ] && echo hw
# Only loopback, never send a token to a controller URL taken verbatim from JSON.
api=$(json '@.experimental.clash_api.external_controller')
secret=$(json '@.experimental.clash_api.secret')
port=
if [ "$owner" = ax3ctl ]; then
    case $secret in ''|*[[:space:][:cntrl:]]*) secret=;; esac
    if [ "$api" = 127.0.0.1:19091 ] && [ -n "$secret" ]; then
        echo controller
        [ "$core_ready" = 1 ] && port=19091
    fi
else
    [ -n "$api" ] || echo config_only
    case $api in 127.0.0.1:*|0.0.0.0:*|localhost:*|\[::\]:*|:*) port=${api##*:};; esac
    case $port in ''|*[!0-9]*) port=;; esac
fi
tags=$(json '@.outbounds[@.type="selector"].tag')
routes=$(json '@.route.rules[*].outbound')
for tag in svc-youtube svc-telegram svc-discord svc-github svc-github-api svc-ai; do
    printf '%s\n' "$tags" | grep -Fxq "$tag" && printf '%s\n' "$routes" | grep -Fxq "$tag" || continue
    echo "$tag"
    if [ "$owner" = momo ] && [ -z "$api" ]; then
        configured=$(json "@.outbounds[@.tag=\"$tag\"].default")
        case $configured in block-check|warp-v4|direct-out) echo "$tag=$configured";; esac
        continue
    fi
    [ -n "$port" ] || continue
    body=$(printf 'Authorization: Bearer %s\n' "$secret" | curl -q -fsS -m 2 --noproxy '*' -H @- "http://127.0.0.1:$port/proxies/$tag") || continue
    now=$(printf '%s\n' "$body" | jsonfilter -e '@.now') || continue
    case $now in block-check|warp-v4|direct-out) echo "$tag=$now";; esac
done
echo done
