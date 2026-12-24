#!/bin/sh
# Run only after agreeing to a router test. This helper is not part of the IPK.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077
name=glinet-discord-voice
guard=/tmp/glinet-discord-voice-trial
service='{"name":"glinet-discord-voice-trial"}'
fail() { echo "$*" >&2; exit 1; }
installed() { opkg list-installed "$name" | awk -v n="$name" '$1==n {print $3}'; }
refresh() {
    update_plugins_db offline
    [ "$(sqlite3 /tmp/plugins.db "select count(*) from plugins where name='$name' and version='$version' and status='1';")" = 1 ]
}
cleanup_guard() {
    rm -f "$guard/ready" "$guard/worker" "$guard/installed" "$guard/version"
    rmdir "$guard"
    ubus call service delete "$service" >/dev/null 2>&1 || true
}
if [ "${1:-}" = worker ]; then
    [ "$0" = "$guard/worker" ] && [ -d "$guard" ] && [ ! -L "$guard" ] || exit 1
    version=$(cat "$guard/version")
    : > "$guard/ready"
    remaining=600
    while [ "$remaining" -gt 0 ]; do
        sleep 5
        remaining=$((remaining-5))
        if [ -e "$guard/installed" ] && [ ! -e "/usr/lib/opkg/info/$name.control" ]; then
            cleanup_guard
            exit 0
        fi
    done
    tries=6
    while [ "$tries" -gt 0 ]; do
        current=$(installed)
        if [ -z "$current" ] && [ ! -e "/usr/lib/opkg/info/$name.control" ]; then break; fi
        if [ "$current" = "$version" ]; then
            /etc/init.d/glinet-discord-voice stop || true
            if opkg remove "$name"; then
                update_plugins_db offline || true
                break
            fi
        elif [ -n "$current" ]; then
            logger -t "$name" 'Trial version changed, automatic removal skipped'
            break
        fi
        tries=$((tries-1))
        sleep 5
    done
    [ "$tries" -gt 0 ] || logger -t "$name" 'Trial cleanup failed, verify manually'
    cleanup_guard
    exit 0
fi
[ "$#" = 3 ] || fail 'Usage: sh install.sh trial|install|upgrade /tmp/...ipk SHA256'
case "$1" in trial|install|upgrade) ;; *) fail 'Invalid action' ;; esac
[ "$(id -u)" = 0 ] && [ "$(cat /tmp/sysinfo/model)" = 'GL.iNet GL-MT6000' ] &&
[ "$(cat /etc/glversion)" = 4.11.5 ] || fail 'Expected stock Flint 2 4.11.5'
for tool in ubus opkg nft sqlite3 sha256sum tar update_plugins_db; do command -v "$tool" >/dev/null || fail "Missing $tool"; done
case "$2" in /tmp/*.ipk) ;; *) fail 'Expected an absolute local IPK path under /tmp' ;; esac
[ -f "$2" ] && [ ! -L "$2" ] && [ "${#3}" = 64 ] && [ "$(sha256sum "$2" | awk '{print $1}')" = "$3" ] || fail 'SHA256 mismatch'
control=$(tar -xzOf "$2" ./control.tar.gz | tar -xzOf - ./control)
[ "$(printf '%s\n' "$control" | awk '$1=="Package:" {print $2}')" = "$name" ] || fail 'Wrong package'
version=$(printf '%s\n' "$control" | awk '$1=="Version:" {print $2}')
printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+-[1-9][0-9]*$' || fail 'Unexpected version'
for dep in gl-oui-rpc ip-full nftables-nojson amneziawg-tools wireguard-tools rpcd; do
    opkg list-installed "$dep" | grep -q "^$dep - " || fail "Missing stock package $dep"
done
[ ! -e "$guard" ] && [ ! -L "$guard" ] || fail 'A trial is pending'
current=$(installed)
if [ "$1" = upgrade ]; then
    [ -n "$current" ] && opkg compare-versions "$current" '<<' "$version" || fail 'Expected an older version'
else
    [ -z "$current" ] && [ ! -e "/usr/lib/opkg/info/$name.control" ] || fail 'Not a clean install'
    for dir in "/etc/$name" "/var/run/$name"; do
        [ ! -L "$dir" ] || fail 'Unexpected directory link'
        [ -e "$dir" ] || continue
        [ -d "$dir" ] && [ -f "$dir/.owned" ] && [ ! -L "$dir/.owned" ] || fail 'Unexpected private directory'
        for item in config.json owner lock panel.sock incident disabled; do
            [ ! -e "$dir/$item" ] && [ ! -L "$dir/$item" ] || fail 'Unexpected previous settings'
        done
    done
    tables=$(nft list tables)
    if printf '%s\n' "$tables" | grep -Eq '^table ip (gl_discord_voice|dcv_[0-9]+_[0-9]+)$'; then fail 'Voice table already exists'; fi
fi
if [ "$1" = trial ]; then
    mkdir "$guard"
    cp "$0" "$guard/worker"
    echo "$version" > "$guard/version"
    if ! ubus call service add '{"name":"glinet-discord-voice-trial","instances":{"guard":{"command":["/bin/sh","/tmp/glinet-discord-voice-trial/worker","worker"]}}}'; then
        rm -f "$guard/worker" "$guard/version"
        rmdir "$guard"
        fail 'Rollback timer failed to register'
    fi
    sleep 1
    if [ ! -f "$guard/ready" ]; then
        cleanup_guard
        fail 'Rollback timer failed to start, installation cancelled'
    fi
    echo 'Trial rollback armed for 600 seconds. Do not reboot or change the package version.'
fi
opkg install "$2"
[ "$(installed)" = "$version" ] || fail 'Unexpected installed version'
if [ "$1" = trial ]; then : > "$guard/installed"; fi
refresh || fail 'Plug-ins registration not confirmed'
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if [ -S "/var/run/$name/panel.sock" ]; then echo 'Installed. Reopen VPN and Applications > Plug-ins.'; exit 0; fi
    sleep 1
done
fail 'Panel socket unavailable'
