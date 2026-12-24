#!/usr/bin/env bash
# Offline only. Execute the frozen prototype with fixed simulated router commands.
set -euo pipefail
export LC_ALL=C
root=$(cd "$(dirname "$0")/.." && pwd)
node "$root/tests/evidence.cjs"
mkdir -p "$root/work"
scratch=$(mktemp -d "$root/work/offline.XXXXXX")
cd "$scratch"
tr -d '\015' < "$root/reference/flint.sh" > extracted.sh
bash -n extracted.sh
cat > fixture.sh <<'FIX'
export SSH_CONNECTION="192.168.8.42 51777 192.168.8.1 22"
case $scenario in remote) SSH_CONNECTION="192.168.1.42 51777 192.168.8.1 22";; esac
cat() {
 case "$*" in
 /tmp/sysinfo/model) echo 'GL.iNet GL-MT6000';;
 /etc/glversion) if [ "$scenario" = firmware ]; then echo 4.12.1; elif [ "$scenario" = liveprofile ]; then echo 4.11.5; else echo 4.11.3; fi;;
 *) command cat "$@";;
 esac
}
sleep() { :; }
ubus() { echo '{"l3_device":"br-lan"}'; }
jsonfilter() { command cat >/dev/null; echo 'br-lan'; }
awg() {
 test "$*" = "show interfaces" || exit 31
 case "$scenario" in
 noawg) echo '';;
 multi) echo 'wgclient2 wgserver';;
 lost) if test -f applied; then echo ''; else echo wgclient2; fi;;
 *) echo wgclient2;;
 esac
}
config_load() { [ "$*" = route_policy ]; }
config_foreach() { "$1" example; if test "$scenario" = extra; then "$1" another; fi; }
config_get_bool() { enabled=1; }
config_get() { case "$3" in to_type) kind=ipset;; to) target=dst_net_1; if test "$scenario" = exclude; then target='!dst_net'; fi;; esac; }
ip() {
 case "$*" in
 '-4 route get 192.168.8.42') echo '192.168.8.42 dev br-lan src 192.168.8.1';;
 '-o link show dev wgclient2') echo '41: wgclient2: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420';;
 '-4 rule show') echo '6000: from all fwmark 0x2000/0xf000 lookup 1002'
 echo '6000: from all fwmark 0x8000/0xf000 lookup main'
 if test "$scenario" = ambiguous; then echo '6000: from all fwmark 0x1000/0xf000 lookup 1001'; fi;;
 '-4 route show table 1002'|'-4 route show table 1001') echo 'default dev wgclient2 proto static scope link'; echo 'blackhole default metric 42760';;
 '-4 route get 203.0.113.17 from 192.168.8.42 iif br-lan mark '*)
 if test "$scenario" = wrong; then echo '203.0.113.17 via 192.168.8.1 dev wan'; else echo '203.0.113.17 from 192.168.8.42 dev wgclient2 table 1002 mark 0x2000'; fi;;
 *) echo "Unexpected ip $*" >&2; exit 31;;
 esac
}
nft() {
 case "$*" in
 '-c -f '*) command cat "$3" >> "check-$scenario.nft"; [ "$scenario" != rejected ];;
 'list tables') if test "$scenario" = existing; then echo 'table ip dcv_42_2'; fi;;
 'list set ip dcv_42_2 active_pc') echo "elements = { 192.168.8.42 }";;
 '-f '*) command cat "$2" >> applied;;
 'list table ip dcv_42_'*)
 printf 'chain via_awg {\n counter packets 19 bytes 20\n}\nchain count_sent {\n oifname "wgclient2" counter packets 18 bytes 20\n'
 if test "$scenario" = unexpected; then echo ' oifname != "wgclient2" counter packets 1 bytes 20'; else echo ' oifname != "wgclient2" counter packets 0 bytes 0'; fi
 printf '}\nchain count_path {\n counter packets 14 bytes 50\n}\n';;
 'delete table ip dcv_42_'*) echo "DELETED" >> applied;;
 *) echo "Unexpected nft $*" >&2; exit 31;;
 esac
}
FIX
sed -e 's@^    \. /lib/functions.sh$@    :@' -e 's@/tmp/dcv-input@./dcv-input@g' -e 's/^    remaining=$((remaining-5))$/    remaining=$((remaining-90))/' extracted.sh >> fixture.sh
test_case() (
 export scenario=$1
 if test -e applied; then mv applied "applied-prev-$1"; fi
 code=0
 local script=fixture.sh
 local mark=0x2000
 if [ "$scenario" = liveprofile ]; then
   # Only rewrite the simulated command output, never the tested script.
   sed '1,/^# Run on the router/{s/wgclient2/wgclient1/g;s/0x2000/0x1000/g;s/1002/1001/g;}' fixture.sh > live-profile.sh
   script=live-profile.sh
   mark=0x1000
 fi
 bash --noprofile --norc "$script" "$2" > "case-$1.log" 2>&1 || code=$?
 if ! grep -q "$3" "case-$1.log"; then cat "case-$1.log"; exit 1; fi
 case "$4" in
   readonly) test ! -f applied; test "$code" -eq 0;;
   reject) test ! -f applied; test "$code" -ne 0;;
   trial) test "$code" -eq 0; grep -q 'AWG-out=18  AWG-in=14  Other-out=0' "case-$1.log"; grep -q 'DELETED' applied; grep -q 'timeout 35s' applied; grep -Fq "0xffff0fff | $mark" applied; cp applied "$1-sample.nft";;
   rollback) test "$code" -ne 0; grep -q 'DELETED' applied;;
 esac
 echo "PASS: $1"
)
test_case safe check 'CHECK complete' readonly
test_case main test 'READY: 180' trial
grep -q 'update @flows' main-sample.nft
test_case liveprofile test 'READY: 180' trial
test_case unrestricted ports 'Unknown mode' reject
if grep -q '2112a442' main-sample.nft; then exit 1; fi
test_case firmware check 'Expected stock' reject
test_case remote test 'Connect directly' reject
test_case noawg test 'Expected one active AmneziaWG' reject
test_case multi test 'Expected one active AmneziaWG' reject
test_case extra test 'include-list' reject
test_case exclude test 'include-list' reject
test_case ambiguous test 'Cannot verify' reject
test_case wrong test 'Cannot verify' reject
test_case existing test 'Another voice' reject
test_case rejected test 'rejected' reject
test_case lost session 'disappeared' rollback
test_case unexpected test 'Unexpected path' rollback
node "$root/tests/packets.cjs" main-sample.nft 0x2000
node "$root/tests/packets.cjs" liveprofile-sample.nft 0x1000
echo 'PASS: offline checks only. No router was contacted.'
