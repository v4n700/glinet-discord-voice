#!/bin/sh
# Sourced only inside the isolated lab.py VM, after two synthetic flows.
[ "$$" = 1 ] && [ -f /lab.cpio.marker ] || exit 1
await_state() {
    for attempt in $(seq 1 12); do
        status >/tmp/status
        if grep -Fq "$1" /tmp/status; then return 0; fi
        sleep 1
    done
    cat /tmp/status
    return 1
}
step=foreign_policy
ip link add alternate type dummy
ip link set alternate up
ip route add 11.0.0.1/32 dev alternate table main
cat >/tmp/fixture.nft <<'RULES'
create table ip review_fixture
add chain ip review_fixture fixture_pre { type filter hook prerouting priority -146; policy accept; }
add rule ip review_fixture fixture_pre iifname "br-lan" ip saddr 192.168.9.2 ip daddr 11.0.0.1 ip protocol udp counter meta mark set 0x2000
RULES
nft -c -f /tmp/fixture.nft
nft -f /tmp/fixture.nft
/probe
await_state '"candidates":16'
grep -q '"state":"active"' /tmp/status
grep -q '"marked":7,"sent":7,' /tmp/status
grep -q '"other":0,"flows":1' /tmp/status
nft -n list table ip review_fixture | grep -q 'counter packets 5 '
nft delete table ip review_fixture
echo 'PASS earlier policy takes one flow without disrupting the other'

step=point_to_point
ip addr add 198.51.100.10 peer 198.51.100.1/32 dev alternate
sleep 6
status | grep -q '"state":"active"'
nft -n list table ip gl_discord_voice | grep -q '198.51.100.10'
echo 'PASS point-to-point local address excluded without breaking LAN'

step=policy_off
uci set route_policy.global.enabled=0
uci commit route_policy
await_state '"reason":"policy"'
absent
uci set route_policy.global.enabled=1
uci commit route_policy
await_state '"state":"active"'
echo 'PASS global policy off withdraws despite a working route, recovery after enabling'

step=incident
sed 's/priority -146/priority -144/;s/ip saddr 192.168.9.2 //' /tmp/fixture.nft >/tmp/late.nft
nft -c -f /tmp/late.nft
nft -f /tmp/late.nft
/probe
await_state '"reason":"path"'
grep -q '"other":4,"flows":0' /tmp/status
absent
kill -KILL "$(pidof manager)"
sleep 7
ready
grep -q '"reason":"path"' /tmp/status
absent
/probe '{"action":"apply","settings":{"revision":1,"allLAN":true,"enabled":true,"autostart":false,"devices":[]}}' | grep -q '"reason":"path"'
absent
/probe '{"action":"retry","revision":1}' | grep -q '"error":"conflict"'
/probe '{"action":"retry","revision":2,"settings":{}}' | grep -q '"error":"invalid"'
absent
nft delete table ip review_fixture
/probe '{"action":"retry","revision":2}' >/tmp/status
grep -q '"state":"active"' /tmp/status
grep -Fq '"revision":2,"enabled":true,"autostart":false,"allLAN":true' /tmp/status
echo 'PASS late mark change trips Other, survives procd crash and unrelated Apply, explicit retry succeeds'

step=capacity
/probe
await_state '"flows":2'
for i in $(seq 4 129); do
    ip neigh replace "192.168.9.$i" lladdr "02:00:00:00:00:$(printf '%02x' "$i")" nud permanent dev br-lan
done
await_state '"count":128,'
grep -q '"flows":2' /tmp/status
echo '128 neighbors, four successive samples (VM uptime seconds)'
for sample in 1 2 3 4; do
    cat /proc/uptime
    status | sed 's/"clients":\[.*\],"count"/"count"/' | tee /tmp/status
    grep -q '"state":"active"' /tmp/status
    grep -q '"count":128,' /tmp/status
    grep -q '"flows":2' /tmp/status
    sleep 5
done
ip neigh replace 192.168.9.130 lladdr 02:00:00:00:00:82 nud permanent dev br-lan
await_state '"reason":"limit"'
absent
ip neigh del 192.168.9.130 dev br-lan
await_state '"count":128,'
grep -q '"state":"active"' /tmp/status
echo 'PASS 128 verified neighbors, live flows retained, 129 rejected, 128 recovered'

step=foreign_file
echo 'user data' >"/etc/$name/extra"
echo 'notes' >"/etc/$name/.write-notes"
opkg remove "$name"
[ "$(cat "/etc/$name/extra")" = 'user data' ]
[ -f "/etc/$name/.owned" ]
[ ! -e "/etc/$name/config.json" ]
[ ! -e "/var/run/$name" ]
[ ! -e "/usr/libexec/$name" ]
[ ! -e "/usr/share/licenses/$name" ]
absent
sh /install.sh install /tmp/test.ipk "$sha"
ready
grep -q '"state":"off"' /tmp/status
[ "$(cat "/etc/$name/extra")" = 'user data' ]
[ "$(cat "/etc/$name/.write-notes")" = notes ]
rm "/etc/$name/extra" "/etc/$name/.write-notes"
opkg remove "$name"
removed
echo 'PASS additional files preserved, clean reinstall and removal'
trap - EXIT
echo 'PASS ARM64'
echo o >/proc/sysrq-trigger
sleep 1
reboot -f
