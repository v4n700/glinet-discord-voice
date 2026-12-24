#!/bin/sh
# Sourced only by the disposable ARM64 init. Never run on a router.
[ "$$" = 1 ] && [ -f /lab.cpio.marker ] || exit 1
step=feed_source
ip link set lo up
ip address replace 127.0.0.1/8 dev lo
ln -s /feed/next /feed/current
/feedserver &
server=$!
sleep 1
kill -0 "$server"
previous=$(cat /feed/previous.version)
next=$(cat /feed/next.version)
plugin_rpc '{"object":"plugins","method":"set_config","args":{"source":[{"name":"glinet_discord_voice","url":"http://127.0.0.1:18080/voice"}]}}'
plugin_rpc '{"object":"plugins","method":"get_config","args":{}}' | tee /tmp/sources
grep -q 'glinet_discord_voice' /tmp/sources
grep -Fxq 'src/gz glinet_discord_voice http://127.0.0.1:18080/voice' /etc/opkg/customfeeds.conf
grep -qx 'option check_signature' /etc/opkg.conf
key=/etc/opkg/keys/d577514fcaf7afff
[ ! -e "$key" ]
step=feed_untrusted
# The stock updater may return success on a signature error. Check both lists.
opkg update >/tmp/untrusted 2>&1 || echo 'Update returned an error'
cat /tmp/untrusted
grep -q 'Signature check failed' /tmp/untrusted
[ -z "$(opkg list "$name")" ]
[ -z "$(check_db)" ]
echo 'PASS untrusted source rejected'

step=feed_trusted
[ "$(usign -F -p /discord-voice.pub)" = d577514fcaf7afff ]
opkg-key add /discord-voice.pub
cmp /discord-voice.pub "$key"
opkg-key verify /feed/next/Packages.sig /feed/next/Packages.gz
opkg-key verify /feed/previous/Packages.sig /feed/previous/Packages.gz
echo 'PASS both repository signatures verified with stock opkg-key'
refresh_feed() {
    # Same Refresh RPC as the web UI. The fixture has one loopback feed.
    plugin_rpc '{"object":"plugins","method":"update_repository","args":{}}' | tee /tmp/update
    if grep -q 'err_msg' /tmp/update; then exit 1; fi
    for i in $(seq 1 32); do
        sleep 1
        plugin_rpc '{"object":"plugins","method":"get_repository_status","args":{}}' >/tmp/refresh
        if grep -q '"status": 2' /tmp/refresh; then break; fi
    done
    cat /tmp/refresh
    grep -q '"status": 2' /tmp/refresh
    check_db
}
feed_install() {
    plugin_rpc '{"object":"plugins","method":"install_package","args":{"name":["glinet-discord-voice"]}}' | tee /tmp/install
    grep -q '"info":' /tmp/install
    if grep -q 'err_msg' /tmp/install; then exit 1; fi
    ready
    [ "$(opkg list-installed "$name")" = "$name - $1" ]
    [ "$(check_db)" = "$name|$1|1" ]
}
feed_remove() {
    plugin_rpc '{"object":"plugins","method":"remove_package","args":{"name":"glinet-discord-voice","force":false}}' | tee /tmp/remove
    grep -q 'Removing package glinet-discord-voice' /tmp/remove
    removed
    [ "$(check_db)" = "$name|$next|0" ]
}
refresh_feed
plugin_rpc '{"object":"plugins","method":"get_list","args":{"status":0,"limit":8,"page":1,"search_condition":"glinet-discord-voice"}}' | tee /tmp/list
grep -q '"name": "glinet-discord-voice"' /tmp/list
grep -q '"status": 0' /tmp/list
grep -Fq "\"version\": \"$next\"" /tmp/list
step=feed_clean_install
feed_install "$next"
grep -q '"state":"off"' /tmp/status
grep -q '"enabled":false,"autostart":false,"allLAN":false,"devices":\[\]' /tmp/status
if opkg compare-versions "$next" '>=' '0.4.0-1'; then grep -q '"mode":"vpn"' /tmp/status; fi
absent
feed_remove
echo "PASS signed feed Install and Uninstall $next"

step=feed_previous
ln -sfn /feed/previous /feed/current
refresh_feed
feed_install "$previous"
if opkg compare-versions "$previous" '>=' '0.4.0-1'; then
    /probe '{"action":"apply","settings":{"revision":0,"allLAN":false,"enabled":true,"autostart":true,"devices":["02:00:00:00:00:03"],"mode":"vpn","profile":"auto"}}' | tee /tmp/status
else
    /probe '{"action":"apply","settings":{"revision":0,"allLAN":false,"enabled":true,"autostart":true,"devices":["02:00:00:00:00:03"]}}' | tee /tmp/status
fi
grep -q '"state":"active"' /tmp/status
cp "/etc/$name/config.json" /tmp/settings
step=feed_update_available
ln -sfn /feed/next /feed/current
refresh_feed
opkg compare-versions "$previous" '<<' "$next"
plugin_rpc '{"object":"plugins","method":"get_list","args":{"status":2,"limit":8,"page":1,"search_condition":"glinet-discord-voice"}}' | tee /tmp/list
grep -q '"name": "glinet-discord-voice"' /tmp/list
grep -q '"status": 2' /tmp/list
grep -Fq "\"version\": \"$previous\"" /tmp/list
grep -Fq "\"new_version\": \"$next\"" /tmp/list
step=feed_upgrade
feed_install "$next"
cmp /tmp/settings "/etc/$name/config.json"
if opkg compare-versions "$next" '>=' '0.4.0-1'; then grep -q '"mode":"vpn"' /tmp/status; fi
grep -q '"revision":1,"enabled":true,"autostart":true,"allLAN":false,"devices":\["02:00:00:00:00:03"\]' /tmp/status
grep -q '"state":"active"' /tmp/status
grep -q '"count":1' /tmp/status
feed_remove
echo "PASS Plug-ins Update $previous to $next, settings retained, package removed"
step=feed_cleanup
plugin_rpc '{"object":"plugins","method":"set_config","args":{"source":[]}}'
plugin_rpc '{"object":"plugins","method":"get_config","args":{}}' | tee /tmp/sources
if grep -q glinet_discord_voice /tmp/sources /etc/opkg/customfeeds.conf; then exit 1; fi
opkg-key remove /discord-voice.pub
[ ! -e "$key" ]
echo 'PASS test source and public key removed'
kill "$server"
trap - EXIT
echo 'PASS ARM64'
echo o >/proc/sysrq-trigger
sleep 1
reboot -f
