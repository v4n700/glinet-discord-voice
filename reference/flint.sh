# Run on the router over a verified SSH connection. No persistent install.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
fail() { printf 'STOP: %s\n' "$*" >&2; exit 1; }
mode=${1:-check}
case "$mode" in
    check) duration=0 ;;
    test) duration=180 ;;
    session) duration=28800 ;;
    *) fail "Unknown mode" ;;
esac
[ "$(cat /tmp/sysinfo/model)" = 'GL.iNet GL-MT6000' ] || fail "Expected Flint 2"
case "$(cat /etc/glversion)" in 4.11.3|4.11.5) ;; *) fail "Expected stock 4.11.3 or 4.11.5" ;; esac
[ ! -e /var/run/glinet-reality/active-lease ] || fail "REALITY is running"
for tool in nft ip awg ubus jsonfilter awk; do
    command -v "$tool" >/dev/null || fail "Missing $tool"
done
client=${SSH_CONNECTION%% *}
printf '%s\n' "$client" | awk -F. '
    NF == 4 && $1 == "192" && $2 == "168" && $3 == "8" &&
    $4 ~ /^[1-9][0-9]?[0-9]?$/ && $4 >= 2 && $4 <= 254 { ok=1 }
    END { exit !(NR==1 && ok) }' || fail "Connect directly from the 192.168.8.0/24 LAN"
lan=$(ubus -t 3 call network.interface.lan status | jsonfilter -e '@.l3_device')
case "$lan" in ''|*[!0-9a-zA-Z_.-]*) fail "LAN bridge unknown" ;; esac
ip -4 route get "$client" | awk -v dev="$lan" '
    NR==1 && $2=="dev" && $3==dev { ok=1 } END { exit !ok }' ||
    fail "SSH client must be directly on the main LAN"

# Only one enabled positive domain/IP policy. Ignore the actual list contents.
single_policy() (
    set +u
    . /lib/functions.sh
    count=0
    positive=0
    inspect_rule() {
        local enabled kind target
        config_get_bool enabled "$1" enabled 0
        [ "$enabled" = 1 ] || return 0
        count=$((count+1))
        config_get kind "$1" to_type
        config_get target "$1" to
        case "$target" in ''|'!'*) return 0 ;; esac
        if [ "$kind" = ipset ]; then positive=$((positive+1)); fi
        return 0
    }
    config_load route_policy || exit 1
    config_foreach inspect_rule rule || exit 1
    [ "$count:$positive" = 1:1 ]
)
single_policy || fail "Expected one active GL.iNet include-list tunnel"
vpn=$(awg show interfaces) || fail "Cannot query AWG interfaces"
case "$vpn" in ''|*[!0-9a-zA-Z_.-]*) fail "Expected one active AmneziaWG interface" ;; esac
[ "$vpn" != "$lan" ] || fail "Invalid VPN interface"
# Only consider a vendor fwmark whose separate table has an AWG default.
# The local route lookup does not send any packet to the example address.
discover() {
    [ "$(awg show interfaces)" = "$vpn" ] || return 1
    ip -o link show dev "$vpn" | awk -F'[<>]' '$2 ~ /(^|,)UP(,|$)/ {ok=1} END{exit !ok}' || return 1
    pairs=$(ip -4 rule show | awk '
        $1=="6000:" && $2=="from" && $3=="all" && $4=="fwmark" &&
        $5 ~ /^0x[1-7]000\/0xf000$/ && $6=="lookup" && $7 ~ /^[1-9][0-9]*$/ {
            split($5,m,"/"); print m[1] ":" $7
        }')
    selected=
    for pair in $pairs; do
        table=${pair#*:}
        bits=${pair%:*}
        ip -4 route show table "$table" | awk -v v="$vpn" '
            $1=="default" {n++; if($2=="dev" && $3==v) ok=1}
            END {exit !(n==1 && ok)}' || continue
        ip -4 route get 203.0.113.17 from "$client" iif "$lan" mark "$bits" 2>/dev/null |
            awk -v v="$vpn" 'NR==1 {for(i=1;i<NF;i++) if($i=="dev" && $(i+1)==v) ok=1}
                END {exit !ok}' || continue
        [ -z "$selected" ] || return 1
        selected=$pair
    done
    [ -n "$selected" ] || return 1
    printf '%s\n' "$selected"
}
selection=$(discover) || fail "Cannot verify a unique active GL.iNet route to AWG"
mark=${selection%:*}
printf 'PASS: Flint 2 / AWG route verified; mark=%s table=%s\n' "$mark" "${selection#*:}"
# Per-process table. A short-lived address gates all routing changes.
name=dcv_${client##*.}_$$
umask 077
# OpenWrt does not necessarily create /dev/stdin for nft -f -.
run_nft() (
    file=$(mktemp /tmp/dcv-input.XXXXXX) || exit 1
    trap 'rm -f "$file"' EXIT
    cat > "$file" || exit 1
    nft "$@" -f "$file"
)
base="ip $name"
ports='{ 19294-19344, 50000-50100 }'
private='{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 }'
key='ip daddr . udp sport . udp dport'
reverse='ip saddr . udp dport . udp sport'
rules() {
    outfilter="$key @flows"
    infilter="$reverse @flows"
    cat <<EOF
create table $base
add set $base active_pc { type ipv4_addr; flags timeout; }
add element $base active_pc { $client timeout 35s }
add chain $base before_route { type filter hook prerouting priority -145; policy accept; }
add chain $base classify
add chain $base via_awg
add chain $base count_path { type filter hook forward priority 5; policy accept; }
add chain $base count_sent
add rule $base before_route iifname "$lan" ip saddr @active_pc ip protocol udp udp dport $ports counter jump classify
add rule $base classify ip daddr $private return
add rule $base classify meta mark & 0x0000f000 != 0 meta mark & 0x0000f000 != 0x8000 meta mark & 0x0000f000 != $mark return
EOF
    # The source IPv4 is fixed by active_pc, the L4 protocol is UDP.
    # Offsets below are in bits from the start of the UDP header.
    # Discovery = 74 payload bytes, type 1, length 70, 64 zero address bytes.
    # Do not pick up generic STUN from browsers, games and other messengers.
    cat <<EOF
add set $base flows { type ipv4_addr . inet_service . inet_service; flags dynamic,timeout; timeout 2m; size 512; }
add rule $base classify ip protocol udp $key @flows goto via_awg
add rule $base classify ip protocol udp udp length 82 @th,64,32 0x00010046 @th,128,128 0 @th,256,128 0 @th,384,128 0 @th,512,128 0 counter goto via_awg
add rule $base via_awg ip protocol udp update @flows { $key timeout 2m }
add rule $base via_awg counter meta mark set meta mark & 0xffff0fff | $mark
add rule $base count_path iifname "$lan" ip saddr @active_pc ip protocol udp udp dport $ports $outfilter jump count_sent
add rule $base count_sent ip daddr $private return
add rule $base count_sent oifname "$vpn" counter
add rule $base count_sent oifname != "$vpn" counter
add rule $base count_path iifname "$vpn" ip daddr @active_pc ip protocol udp udp sport $ports $infilter counter
EOF
}
check_rules() {
    payload=$(rules "$1") || return 1
    printf '%s\n' "$payload" | run_nft -c
}
if [ "$mode" = check ]; then
    a=1
    if check_rules test; then echo 'PASS: signatures and flow tracking'; a=0
    else echo 'FAIL: signature mode'; fi
    echo 'CHECK complete. No rules applied.'
    exit "$a"
fi

# Avoid overlapping tests. Never modify another process's table.
existing=$(nft list tables | awk -v prefix="dcv_${client##*.}_" '
    $1=="table" && $2=="ip" && index($3,prefix)==1 && $3~/^dcv_[0-9]+_[0-9]+$/ { print $3 }')
for previous in $existing; do
    if nft list set ip "$previous" active_pc 2>/dev/null | grep -q 'elements ='; then
        fail "Another voice session is active. Close it first, then wait 35 seconds."
    fi
done
check_rules "$mode" || fail "nft --check rejected the selected mode. Nothing applied."
[ "$selection" = "$(discover)" ] || fail "AWG route changed"
cleanup() {
    trap - EXIT INT TERM HUP
    if nft delete table ip "$name" 2>/dev/null; then
        echo 'STOPPED: temporary table removed.'
    else
        echo 'Check table status. Its client entry expires 35s after the last refresh.' >&2
    fi
}
# One atomic create. Only clean up if our transaction succeeded.
payload=$(rules "$mode") || fail "Cannot prepare rules"
printf '%s\n' "$payload" | run_nft || fail "Could not install temporary table"
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
printf 'READY: %s seconds. Join Discord voice now. IPv4 only.\n' "$duration"
remaining=$duration
while [ "$remaining" -gt 0 ]; do
    sleep 5
    remaining=$((remaining-5))
    [ "$selection" = "$(discover)" ] || fail "AWG route disappeared or changed"
    [ ! -e /var/run/glinet-reality/active-lease ] || fail "REALITY became active"
    counters=$(nft list table ip "$name") || fail "Voice table unavailable"
    printf '%s\n' "$counters" | awk -v left="$remaining" '
        $1=="chain" {ch=$2}
        /counter packets/ {
            for(i=1;i<NF;i++) if($i=="packets") {
                if(ch=="before_route") candidates=$(i+1)
                if(ch=="via_awg") marked=$(i+1)
                if(ch=="count_path") answers=$(i+1)
                if(ch=="count_sent" && /!=/) other=$(i+1)
                if(ch=="count_sent" && !/!=/) sent=$(i+1)
            }
        }
        END { printf "%5ds  Matched=%d  AWG-out=%d  AWG-in=%d  Other-out=%d  Candidates=%d\n",
            left, marked, sent, answers, other, candidates; if(other>0) exit 2 }' ||
        fail "Unexpected path or output interrupted"
    [ "$remaining" -gt 0 ] || break
    # Refresh the short lease atomically. No change to other tables or sets.
    run_nft <<EOF
delete element $base active_pc { $client }
add element $base active_pc { $client timeout 35s }
EOF
done
