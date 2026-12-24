#!/bin/sh /etc/rc.common
USE_PROCD=1
START=98
STOP=08

start_service() {
    [ "$(cat /tmp/sysinfo/model)" = 'GL.iNet GL-MT6000' ] &&
    [ "$(cat /etc/glversion)" = 4.11.5 ] || return 1
    local dir=/var/run/glinet-discord-voice
    [ ! -L "$dir" ] || return 1
    if [ ! -e "$dir" ]; then
        (umask 077; mkdir "$dir" && : > "$dir/.owned") || return 1
    fi
    [ -f "$dir/.owned" ] && [ ! -L "$dir/.owned" ] || return 1
    procd_open_instance
    procd_set_param command /usr/libexec/glinet-discord-voice/manager serve
    procd_set_param respawn 3600 5 0
    procd_set_param term_timeout 9
    procd_close_instance
}

service_stopped() {
    /usr/libexec/glinet-discord-voice/manager cleanup
}
